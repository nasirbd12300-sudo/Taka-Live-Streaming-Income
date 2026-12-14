
const { Pool } = require("pg");
const fs = require("fs");
const path = require("path");

async function migrate() {
  if (!process.env.DATABASE_URL) {
    throw new Error("DATABASE_URL is missing");
  }

  const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false }
  });

  try {
    const schemaPath = path.join(__dirname, "../database/schema.sql");
    const sql = fs.readFileSync(schemaPath, "utf8");

    await pool.query(sql);

    console.log("Database tables created successfully.");
  } finally {
    await pool.end();
  }
}

migrate().catch(error => {
  console.error("Migration failed:", error.message);
  process.exit(1);
});
