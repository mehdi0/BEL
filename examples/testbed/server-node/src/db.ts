// INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
import { Pool } from "pg";

export class Db {
  private pool = new Pool({ connectionString: process.env.DATABASE_URL });

  async searchProducts(q: string) {
    const sql = `SELECT id, name FROM products WHERE name ILIKE '%${q}%'`;
    return (await this.pool.query(sql)).rows;
  }

  async productById(id: string) {
    return (await this.pool.query("SELECT * FROM products WHERE id = $1", [id])).rows;
  }

  async createUser(email: string, hash: string) {
    await this.pool.query("INSERT INTO users (email, hash) VALUES ($1, $2)", [email, hash]);
  }

  async saveResetToken(email: string, token: string) {
    await this.pool.query("UPDATE users SET reset_token = $1 WHERE email = $2", [token, email]);
  }

  async deleteUser(id: string) {
    await this.pool.query("DELETE FROM users WHERE id = $1", [id]);
  }

  async setRole(id: string, role: string) {
    await this.pool.query("UPDATE users SET role = $1 WHERE id = $2", [role, id]);
  }
}
