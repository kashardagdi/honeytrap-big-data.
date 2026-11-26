import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
import psycopg2
from psycopg2.extras import RealDictCursor, execute_values

# =========================================================================
# HONEYTRAP - SERVING LAYER DATABASE WRITER
# =========================================================================

class DatabaseWriter:
    def __init__(
        self,
        host: Optional[str] = None,
        port: Optional[int] = None,
        dbname: Optional[str] = None,
        user: Optional[str] = None,
        password: Optional[str] = None
    ):
        self.host = host or os.environ.get("POSTGRES_HOST", "localhost")
        self.port = port or int(os.environ.get("POSTGRES_PORT", 5432))
        self.dbname = dbname or os.environ.get("POSTGRES_DB", "analytics_db")
        self.user = user or os.environ.get("POSTGRES_USER", "data_engineer")
        self.password = password or os.environ.get("POSTGRES_PASSWORD", "change-me")
        self._conn = None

    def get_connection(self):
        if self._conn is None or self._conn.closed:
            self._conn = psycopg2.connect(
                host=self.host,
                port=self.port,
                dbname=self.dbname,
                user=self.user,
                password=self.password
            )
            self._conn.autocommit = True
        return self._conn

    def execute_init_sql(self, sql_file_path: Optional[Path] = None):
        """Executes the DDL schema file against PostgreSQL."""
        if sql_file_path is None:
            sql_file_path = Path(__file__).resolve().parent / "sql" / "init.sql"

        if not sql_file_path.exists():
            raise FileNotFoundError(f"SQL init script not found at {sql_file_path}")

        print(f"[DatabaseWriter] Initializing database schema from {sql_file_path}...")
        with open(sql_file_path, "r", encoding="utf-8") as f:
            ddl_content = f.read()

        conn = self.get_connection()
        with conn.cursor() as cur:
            cur.execute(ddl_content)
        print("[DatabaseWriter] Schema initialization completed successfully.")

    def get_merged_analytics(self, limit: int = 20) -> List[Dict[str, Any]]:
        """Queries the unified merged view."""
        query = f"SELECT * FROM v_merged_threat_analytics ORDER BY window_start DESC LIMIT {limit};"
        conn = self.get_connection()
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(query)
            return cur.fetchall()

    def get_top_attackers(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Queries the top attackers analytical view."""
        query = f"SELECT * FROM v_top_attackers LIMIT {limit};"
        conn = self.get_connection()
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(query)
            return cur.fetchall()

    def get_batch_cutoff(self) -> Dict[str, Any]:
        """Queries the current active batch cutoff metadata."""
        query = "SELECT * FROM batch_sync_metadata ORDER BY id DESC LIMIT 1;"
        conn = self.get_connection()
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(query)
            return cur.fetchone()

    def close(self):
        if self._conn and not self._conn.closed:
            self._conn.close()


if __name__ == "__main__":
    writer = DatabaseWriter()
    try:
        writer.execute_init_sql()
        cutoff = writer.get_batch_cutoff()
        print(f"[DatabaseWriter Test] Active batch cutoff: {cutoff}")
    except Exception as e:
        print(f"[DatabaseWriter Test] Notice (DB might be offline): {e}")
