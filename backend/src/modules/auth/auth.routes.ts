import { Request, Response, Router } from 'express';
import rateLimit from 'express-rate-limit';
import { z } from 'zod';
import { env } from '../../config/env';
import { getDataMode, prisma } from '../../config/prisma';
import { demoStore } from '../../data/demoStore';
import { loadSafeUser, requireAuth } from '../../middleware/auth';
import { asyncHandler } from '../../middleware/errorHandler';
import { validateBody } from '../../middleware/validate';
import { sendSuccess } from '../../utils/apiResponse';
import {
  SESSION_COOKIE_NAME,
  SESSION_TTL_MS,
  hashPassword,
  signSessionToken,
  verifyPassword,
} from '../../utils/crypto';
import { uploadFile } from '../../config/storage';
import { uploadMiddleware } from '../../middleware/upload';
import { hashToken } from '../../utils/qr';
import { AppError } from '../../utils/errors';

const ALLOWED_AVATAR_MIMES = new Set(['image/jpeg', 'image/png', 'image/webp', 'image/gif']);

const router = Router();

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 25,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: 'Too many login attempts. Please wait 15 minutes and try again.',
  },
});

const loginSchema = z.object({
  email: z.string().email('Enter a valid email address.'),
  password: z.string().min(1, 'Password is required.'),
});

const changePasswordSchema = z
  .object({
    currentPassword: z.string().min(1, 'Current password is required.'),
    newPassword: z.string().min(8, 'New password must be at least 8 characters.'),
    confirmPassword: z.string().min(1, 'Please confirm your new password.'),
  })
  .refine((d) => d.newPassword === d.confirmPassword, {
    message: 'New password and confirmation do not match.',
    path: ['confirmPassword'],
  });

const forgotPasswordSchema = z.object({
  email: z.string().email('Enter a valid registered email address.'),
});

const resetPasswordWithTokenSchema = z
  .object({
    token: z.string().min(10, 'Invalid reset token.'),
    newPassword: z.string().min(8, 'New password must be at least 8 characters.'),
    confirmPassword: z.string().min(1, 'Please confirm your new password.'),
  })
  .refine((d) => d.newPassword === d.confirmPassword, {
    message: 'New password and confirmation do not match.',
    path: ['confirmPassword'],
  });

async function recordAccountAudit(
  action: string,
  details: string,
  targetUserId?: string | null,
  actorUserId?: string | null
) {
  if (getDataMode() === 'demo-fallback') {
    demoStore.accountAuditLogs.unshift({
      id: demoStore.makeId('aaud'),
      action,
      details,
      targetUserId: targetUserId || null,
      actorUserId: actorUserId || null,
      createdAt: new Date().toISOString(),
    });
    return;
  }
  try {
    await prisma.accountAuditLog.create({
      data: { action, details, targetUserId: targetUserId || null, actorUserId: actorUserId || null },
    });
  } catch {
    // non-fatal audit log write
  }
}

function getSessionCookieOptions() {
  const isSecure = env.NODE_ENV === 'production' || Boolean(process.env.VERCEL);
  return {
    httpOnly: true,
    sameSite: (isSecure ? 'none' : 'lax') as 'none' | 'lax',
    secure: isSecure,
    path: '/',
  };
}

function setSessionCookie(res: Response, token: string) {
  res.cookie(SESSION_COOKIE_NAME, token, {
    ...getSessionCookieOptions(),
    maxAge: SESSION_TTL_MS,
  });
}

// POST /api/auth/login — Role derived strictly from database record, never from client input
router.post(
  '/login',
  loginLimiter,
  validateBody(loginSchema),
  asyncHandler(async (req, res) => {
    const email = String(req.body.email).trim().toLowerCase();
    const password = String(req.body.password);

    if (getDataMode() === 'demo-fallback') {
      const user = demoStore.users.find((u) => u.email.toLowerCase() === email);
      if (!user || !user.passwordHash) {
        throw new AppError('Invalid email address or password.', 401);
      }
      if (user.isActive === false) {
        throw new AppError('This account has been disabled. Contact the Campus Administrator.', 403);
      }
      const match = await verifyPassword(password, user.passwordHash);
      if (!match) {
        throw new AppError('Invalid email address or password.', 401);
      }
      user.lastLoginAt = new Date().toISOString();
      await recordAccountAudit('LOGIN_SUCCESS', `Logged in as ${user.role}`, user.id, user.id);
      const safeUser = await loadSafeUser(user.id);
      const token = signSessionToken({ sub: user.id, role: user.role, email: user.email });
      setSessionCookie(res, token);
      return sendSuccess(res, { user: safeUser, token }, { message: `Welcome back, ${user.fullName}!` });
    }

    const user = await prisma.user.findUnique({
      where: { email },
      select: {
        id: true,
        email: true,
        fullName: true,
        role: true,
        passwordHash: true,
        isActive: true,
      },
    });
    if (!user || !user.passwordHash) {
      throw new AppError('Invalid email address or password.', 401);
    }
    if (!user.isActive) {
      throw new AppError('This account has been disabled. Contact the Campus Administrator.', 403);
    }
    const match = await verifyPassword(password, user.passwordHash);
    if (!match) {
      throw new AppError('Invalid email address or password.', 401);
    }

    await prisma.user.update({ where: { id: user.id }, data: { lastLoginAt: new Date() } });
    await recordAccountAudit('LOGIN_SUCCESS', `Logged in as ${user.role}`, user.id, user.id);
    const safeUser = await loadSafeUser(user.id);
    const token = signSessionToken({ sub: user.id, role: user.role, email: user.email });
    setSessionCookie(res, token);

    return sendSuccess(res, { user: safeUser, token }, { message: `Welcome back, ${user.fullName}!` });
  })
);

// POST /api/auth/logout
router.post('/logout', (_req: Request, res: Response) => {
  res.clearCookie(SESSION_COOKIE_NAME, getSessionCookieOptions());
  return sendSuccess(res, null, { message: 'Logged out successfully.' });
});

// GET /api/auth/me
router.get(
  '/me',
  requireAuth,
  asyncHandler(async (req, res) => {
    return sendSuccess(res, { user: req.user });
  })
);

// POST /api/auth/change-password
router.post(
  '/change-password',
  requireAuth,
  validateBody(changePasswordSchema),
  asyncHandler(async (req, res) => {
    const userId = req.user!.id;
    const { currentPassword, newPassword } = req.body;
    if (currentPassword === newPassword) {
      throw new AppError('New password must be different from your current password.', 400);
    }

    const newHash = await hashPassword(newPassword);
    const now = new Date();

    if (getDataMode() === 'demo-fallback') {
      const user = demoStore.users.find((u) => u.id === userId);
      if (!user || !user.passwordHash) throw new AppError('Account not found.', 404);
      const valid = await verifyPassword(currentPassword, user.passwordHash);
      if (!valid) throw new AppError('Current password is incorrect.', 400);
      user.passwordHash = newHash;
      user.passwordChangedAt = now.toISOString();
      user.mustChangePassword = false;
      await recordAccountAudit('PASSWORD_CHANGED', 'User changed own password.', user.id, user.id);

      const freshToken = signSessionToken({ sub: user.id, role: user.role, email: user.email });
      setSessionCookie(res, freshToken);
      return sendSuccess(res, null, { message: 'Password updated successfully.' });
    }

    const dbUser = await prisma.user.findUnique({
      where: { id: userId },
      select: { id: true, email: true, role: true, passwordHash: true },
    });
    if (!dbUser || !dbUser.passwordHash) throw new AppError('Account not found.', 404);

    const valid = await verifyPassword(currentPassword, dbUser.passwordHash);
    if (!valid) throw new AppError('Current password is incorrect.', 400);

    await prisma.user.update({
      where: { id: userId },
      data: {
        passwordHash: newHash,
        passwordChangedAt: now,
        mustChangePassword: false,
      },
    });
    await recordAccountAudit('PASSWORD_CHANGED', 'User changed own password.', dbUser.id, dbUser.id);

    const freshToken = signSessionToken({ sub: dbUser.id, role: dbUser.role, email: dbUser.email });
    setSessionCookie(res, freshToken);
    return sendSuccess(res, null, { message: 'Password updated successfully.' });
  })
);

// POST /api/auth/forgot-password — Admin-assisted reset flow (safe non-enumerating response)
router.post(
  '/forgot-password',
  loginLimiter,
  validateBody(forgotPasswordSchema),
  asyncHandler(async (_req, res) => {
    return sendSuccess(res, null, {
      message:
        'If your email is registered, please contact the Campus Administrator (super-admin@gmail.com) to reset your password securely. No plaintext passwords are stored or emailed.',
    });
  })
);

// POST /api/auth/reset-password — Short-lived single-use reset token flow (email-recovery ready)
router.post(
  '/reset-password',
  loginLimiter,
  validateBody(resetPasswordWithTokenSchema),
  asyncHandler(async (req, res) => {
    const tokenHash = hashToken(req.body.token);
    const newHash = await hashPassword(req.body.newPassword);
    const now = new Date();

    if (getDataMode() === 'demo-fallback') {
      const rt = demoStore.passwordResetTokens.find((t) => t.tokenHash === tokenHash);
      if (!rt || rt.usedAt || now.getTime() > new Date(rt.expiresAt).getTime()) {
        throw new AppError('Reset token is invalid or has expired.', 400);
      }
      const user = demoStore.users.find((u) => u.id === rt.userId);
      if (!user) throw new AppError('Account not found.', 404);
      rt.usedAt = now.toISOString();
      user.passwordHash = newHash;
      user.passwordChangedAt = now.toISOString();
      user.mustChangePassword = false;
      await recordAccountAudit('PASSWORD_RESET', 'Password reset via single-use recovery token.', user.id, user.id);
      return sendSuccess(res, null, { message: 'Password reset successfully. You can now log in.' });
    }

    await prisma.$transaction(async (tx) => {
      const rt = await tx.passwordResetToken.findUnique({ where: { tokenHash } });
      if (!rt || rt.usedAt || now.getTime() > rt.expiresAt.getTime()) {
        throw new AppError('Reset token is invalid or has expired.', 400);
      }
      const locked = await tx.passwordResetToken.updateMany({
        where: { id: rt.id, usedAt: null },
        data: { usedAt: now },
      });
      if (locked.count === 0) throw new AppError('Reset token has already been used.', 400);
      await tx.user.update({
        where: { id: rt.userId },
        data: { passwordHash: newHash, passwordChangedAt: now, mustChangePassword: false },
      });
      await tx.accountAuditLog.create({
        data: {
          targetUserId: rt.userId,
          actorUserId: rt.userId,
          action: 'PASSWORD_RESET',
          details: 'Password reset via single-use recovery token.',
        },
      });
    });

    return sendSuccess(res, null, { message: 'Password reset successfully. You can now log in.' });
  })
);

// POST /api/auth/profile-picture — Upload or replace authenticated user's profile picture
router.post(
  '/profile-picture',
  requireAuth,
  uploadMiddleware.single('file'),
  asyncHandler(async (req, res) => {
    if (!req.file) {
      throw new AppError('Please choose an image file (JPEG, PNG, WebP, or GIF).', 400);
    }
    if (!ALLOWED_AVATAR_MIMES.has(req.file.mimetype)) {
      throw new AppError('Only image files (JPEG, PNG, WebP, GIF) are allowed for profile pictures.', 400);
    }
    const stored = await uploadFile(req.file, 'avatars');
    const userId = req.user!.id;

    if (getDataMode() === 'demo-fallback') {
      const u = demoStore.users.find((x) => x.id === userId);
      if (!u) throw new AppError('Account not found.', 404);
      u.avatarUrl = stored.fileUrl;
      return sendSuccess(res, { user: await loadSafeUser(userId), avatarUrl: stored.fileUrl }, { message: 'Profile picture updated.' });
    }

    await prisma.user.update({ where: { id: userId }, data: { avatarUrl: stored.fileUrl } });
    return sendSuccess(res, { user: await loadSafeUser(userId), avatarUrl: stored.fileUrl }, { message: 'Profile picture updated.' });
  })
);

// DELETE /api/auth/profile-picture — Remove authenticated user's profile picture
router.delete(
  '/profile-picture',
  requireAuth,
  asyncHandler(async (req, res) => {
    const userId = req.user!.id;
    if (getDataMode() === 'demo-fallback') {
      const u = demoStore.users.find((x) => x.id === userId);
      if (!u) throw new AppError('Account not found.', 404);
      u.avatarUrl = null;
      return sendSuccess(res, { user: await loadSafeUser(userId), avatarUrl: null }, { message: 'Profile picture removed.' });
    }
    await prisma.user.update({ where: { id: userId }, data: { avatarUrl: null } });
    return sendSuccess(res, { user: await loadSafeUser(userId), avatarUrl: null }, { message: 'Profile picture removed.' });
  })
);

export default router;
