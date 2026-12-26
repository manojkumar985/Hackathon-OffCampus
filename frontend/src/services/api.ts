import axios from 'axios';

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL?.toString().trim() || '/api';

export const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 45000, // Accommodate multi-query transactions over remote PostgreSQL
  withCredentials: true, // Send HTTP-only session cookie automatically
  headers: {
    'Content-Type': 'application/json',
  },
});

// Register a handler for 401 responses so expired sessions cleanly redirect to /login
let unauthorizedHandler: (() => void) | null = null;
export function setUnauthorizedHandler(fn: (() => void) | null) {
  unauthorizedHandler = fn;
}

api.interceptors.response.use(
  (res) => {
    // Detect accidental SPA HTML fallbacks hitting /api/* so dashboards show a clear error instead of crashing
    const contentType = String(res.headers?.['content-type'] || '').toLowerCase();
    const isBlob = res.config?.responseType === 'blob';
    if (!isBlob && contentType.includes('text/html')) {
      return Promise.reject(
        new Error('The API returned HTML instead of JSON. Check your deployment /api routing configuration.')
      );
    }
    return res;
  },
  (err) => {
    const url = String(err?.config?.url || '');
    if (
      axios.isAxiosError(err) &&
      err.response?.status === 401 &&
      !url.includes('/auth/login') &&
      !url.includes('/auth/me')
    ) {
      unauthorizedHandler?.();
    }
    return Promise.reject(err);
  }
);

const SESSION_TOKEN_KEY = 'campus360_session_token';

function readStoredToken(): string | null {
  try {
    return window.sessionStorage.getItem(SESSION_TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setAuthToken(token: string | null) {
  try {
    if (token) {
      window.sessionStorage.setItem(SESSION_TOKEN_KEY, token);
      api.defaults.headers.common['Authorization'] = `Bearer ${token}`;
    } else {
      window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
      delete api.defaults.headers.common['Authorization'];
    }
  } catch {
    if (token) {
      api.defaults.headers.common['Authorization'] = `Bearer ${token}`;
    } else {
      delete api.defaults.headers.common['Authorization'];
    }
  }
}

// Restore bearer token fallback across page reloads (for cross-site hosts that block third-party cookies)
const initialToken = typeof window !== 'undefined' ? readStoredToken() : null;
if (initialToken) {
  api.defaults.headers.common['Authorization'] = `Bearer ${initialToken}`;
}

export function setDemoApiHeaders(role?: string | null, userId?: string | null) {
  if (role) {
    api.defaults.headers.common['x-demo-role'] = role;
  } else {
    delete api.defaults.headers.common['x-demo-role'];
  }
  if (userId) {
    api.defaults.headers.common['x-demo-user-id'] = userId;
  } else {
    delete api.defaults.headers.common['x-demo-user-id'];
  }
}

export function extractErrorMessage(err: unknown, fallback = 'Something went wrong.'): string {
  if (axios.isAxiosError(err)) {
    const data = err.response?.data as { error?: string; message?: string; details?: Array<{ message: string }> } | undefined;
    if (data?.details?.length) {
      return data.details.map((d) => d.message).join(' ');
    }
    if (data?.error) return data.error;
    if (data?.message) return data.message;
    if (err.message) return err.message;
  }
  if (err instanceof Error) return err.message;
  return fallback;
}

export async function uploadCampusFile(file: File, folder = 'general') {
  const formData = new FormData();
  formData.append('file', file);
  formData.append('folder', folder);
  const res = await api.post('/upload', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  });
  return res.data.data as {
    fileName: string;
    fileUrl: string;
    mimeType: string;
    sizeBytes: number;
    storage: string;
  };
}
