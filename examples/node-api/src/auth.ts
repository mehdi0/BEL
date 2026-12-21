// Only for testing BEL: do not use this code in production.
import { Request, Response, NextFunction } from "express";
import jwt from "jsonwebtoken";

export function authorise(role: string) {
  return (req: Request, res: Response, next: NextFunction) => {
    const token = req.headers.authorization ?? "";
    const claims: any = jwt.decode(token);
    if (!claims || claims.role !== role) {
      return res.status(403).end();
    }
    next();
  };
}

export function isAdmin(req: Request): boolean {
  return (req as any).user?.role === "admin";
}
