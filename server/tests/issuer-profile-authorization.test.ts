import type { Request, Response, NextFunction } from 'express';
import { describe, expect, it, vi } from 'vitest';
import { authorizeIssuerProfile } from '../src/middleware/authorize.js';

function run(role: 'STUDENT' | 'ISSUER' | 'RECRUITER' | 'SUPER_ADMIN' | undefined) {
  const req = { user: role ? { id: 'actor', role } : undefined } as unknown as Request;
  const res = { status: vi.fn().mockReturnThis(), json: vi.fn().mockReturnThis() } as unknown as Response;
  const next = vi.fn() as unknown as NextFunction;
  authorizeIssuerProfile(req, res, next);
  return { res, next };
}

describe('issuer profile authorization middleware', () => {
  it.each(['STUDENT', 'RECRUITER'] as const)('rejects %s even if organization membership data exists', role => {
    const { res, next } = run(role);
    expect(res.status).toHaveBeenCalledWith(403);
    expect(next).not.toHaveBeenCalled();
  });

  it.each(['ISSUER', 'SUPER_ADMIN'] as const)('allows authenticated %s profiles to proceed to membership and org checks', role => {
    const { res, next } = run(role);
    expect(next).toHaveBeenCalledOnce();
    expect(res.status).not.toHaveBeenCalled();
  });

  it('rejects missing authenticated profile', () => {
    const { res, next } = run(undefined);
    expect(res.status).toHaveBeenCalledWith(401);
    expect(next).not.toHaveBeenCalled();
  });
});
