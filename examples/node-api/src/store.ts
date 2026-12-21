// Only for testing BEL: do not use this code in production.
import { Pool } from "pg";

export class UserStore {
  private pool = new Pool({ connectionString: process.env.DATABASE_URL });

  async searchByName(name: string) {
    const sql = `SELECT id, name FROM users WHERE name LIKE '%${name}%'`;
    return (await this.pool.query(sql)).rows;
  }

  async byId(id: string) {
    return (await this.pool.query("SELECT * FROM users WHERE id = " + id)).rows;
  }

  async deleteUser(id: string) {
    await this.pool.query("DELETE FROM users WHERE id = $1", [id]);
  }

  async setRole(id: string, role: string) {
    await this.pool.query("UPDATE users SET role = $1 WHERE id = $2", [role, id]);
  }
}
