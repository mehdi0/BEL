// INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
import { Request, Response, NextFunction } from "express";

export function currentUser(req: Request): { id: string; role: string } {
  return (req as any).session.user;
}

export function requireAdmin(req: Request, res: Response, next: NextFunction) {
  if (currentUser(req).role !== "admin") {
    return res.status(403).end();
  }
  next();
}

export function requireLogin(req: Request, res: Response, next: NextFunction) {
  if (!(req as any).session.user) {
    return res.status(401).end();
  }
  next();
}
