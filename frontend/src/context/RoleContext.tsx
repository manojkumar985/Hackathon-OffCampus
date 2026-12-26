import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { api, setAuthToken, setDemoApiHeaders, setUnauthorizedHandler } from '@/services/api';
import { UserRole } from '@/types';

export interface ActivePersona {
  role: UserRole;
  userId: string;
  profileId: string;
  displayName: string;
  subtitle: string;
  email: string;
  avatarUrl?: string | null;
  mustChangePassword?: boolean;
  studentProfileId?: string | null;
  teacherProfileId?: string | null;
  securityGuardProfileId?: string | null;
}

interface AuthUserResponse {
  id: string;
  email: string;
  fullName: string;
  role: UserRole;
  phone: string | null;
  avatarUrl: string | null;
  mustChangePassword: boolean;
  studentProfileId: string | null;
  teacherProfileId: string | null;
  securityGuardProfileId: string | null;
  profileLabel: string;
}

const VALID_ROLES: UserRole[] = ['STUDENT', 'TEACHER', 'ADMIN', 'WARDEN', 'SECURITY_GUARD'];

function isValidAuthUser(u: unknown): u is AuthUserResponse {
  if (!u || typeof u !== 'object') return false;
  const rec = u as Record<string, unknown>;
  return typeof rec.id === 'string' && typeof rec.role === 'string' && VALID_ROLES.includes(rec.role as UserRole);
}

export function getDashboardPathForRole(role: UserRole): string {
  switch (role) {
    case 'STUDENT':
      return '/student';
    case 'TEACHER':
      return '/teacher';
    case 'ADMIN':
      return '/admin';
    case 'WARDEN':
      return '/warden';
    case 'SECURITY_GUARD':
      return '/security-guard';
    default:
      return '/login';
  }
}

function toPersona(u: AuthUserResponse): ActivePersona {
  return {
    role: u.role,
    userId: u.id,
    profileId: u.studentProfileId || u.teacherProfileId || u.securityGuardProfileId || u.id,
    displayName: u.fullName,
    subtitle: u.profileLabel,
    email: u.email,
    avatarUrl: u.avatarUrl,
    mustChangePassword: u.mustChangePassword,
    studentProfileId: u.studentProfileId,
    teacherProfileId: u.teacherProfileId,
    securityGuardProfileId: u.securityGuardProfileId,
  };
}

interface RoleContextValue {
  role: UserRole | null;
  persona: ActivePersona | null;
  isLoading: boolean;
  isAuthenticated: boolean;
  login: (email: string, password: string) => Promise<ActivePersona>;
  logout: () => Promise<void>;
  refreshUser: () => Promise<void>;
  // Kept strictly for profile-name updates inside the current authenticated session
  selectRole: (_role: UserRole, customPersona?: Partial<ActivePersona>) => void;
  clearRole: () => void;
}

const RoleContext = createContext<RoleContextValue | undefined>(undefined);

export function RoleProvider({ children }: { children: React.ReactNode }) {
  const [persona, setPersona] = useState<ActivePersona | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  const clearSession = useCallback(() => {
    setPersona(null);
    setAuthToken(null);
    setDemoApiHeaders(null, null);
  }, []);

  const refreshUser = useCallback(async () => {
    try {
      const res = await api.get('/auth/me');
      const user = res.data?.data?.user;
      if (isValidAuthUser(user)) {
        const p = toPersona(user);
        setPersona(p);
        setDemoApiHeaders(p.role, p.userId);
      } else {
        clearSession();
      }
    } catch {
      clearSession();
    } finally {
      setIsLoading(false);
    }
  }, [clearSession]);

  useEffect(() => {
    setUnauthorizedHandler(clearSession);
    refreshUser();
    return () => setUnauthorizedHandler(null);
  }, [clearSession, refreshUser]);

  const login = async (email: string, password: string): Promise<ActivePersona> => {
    const res = await api.post('/auth/login', { email, password });
    const user = res.data?.data?.user;
    const token = res.data?.data?.token;
    if (!isValidAuthUser(user)) {
      throw new Error('Unexpected login response from server. Please check API deployment configuration.');
    }
    setAuthToken(typeof token === 'string' && token ? token : null);
    const p = toPersona(user);
    setPersona(p);
    setDemoApiHeaders(p.role, p.userId);
    return p;
  };

  const logout = async () => {
    try {
      await api.post('/auth/logout');
    } catch {
      // clear locally even if network fails
    }
    clearSession();
  };

  // Profile pages call this solely to update the displayed name/subtitle locally after PUT
  const selectRole = (_role: UserRole, customPersona?: Partial<ActivePersona>) => {
    setPersona((prev) => (prev ? { ...prev, ...customPersona, role: prev.role } : prev));
  };

  const clearRole = () => {
    void logout();
  };

  return (
    <RoleContext.Provider
      value={{
        role: persona?.role || null,
        persona,
        isLoading,
        isAuthenticated: Boolean(persona),
        login,
        logout,
        refreshUser,
        selectRole,
        clearRole,
      }}
    >
      {children}
    </RoleContext.Provider>
  );
}

export function useRole() {
  const ctx = useContext(RoleContext);
  if (!ctx) throw new Error('useRole must be used inside RoleProvider');
  return ctx;
}
