import express from "express";
import { createServer as createViteServer } from "vite";
import path from "path";
import Database from "better-sqlite3";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import dotenv from "dotenv";
import { fileURLToPath } from "url";

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = 3000;
const JWT_SECRET = process.env.JWT_SECRET || "mishwar_secret";

// Database Initialization
const db = new Database(process.env.DB_PATH || "./database.sqlite");

// Create Tables
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    phone TEXT,
    password_hash TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS clients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    phone TEXT NOT NULL,
    age INTEGER,
    governorate TEXT,
    profession TEXT,
    destination_country TEXT,
    status TEXT DEFAULT 'مهتم',
    notes TEXT,
    image_url TEXT,
    follow_up_date DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id INTEGER,
    message_content TEXT NOT NULL,
    scheduled_datetime DATETIME NOT NULL,
    status TEXT DEFAULT 'قيد الانتظار',
    sent_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE CASCADE
  );
`);

app.use(express.json());

// Auth Middleware
const authenticateToken = (req: any, res: any, next: any) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) return res.status(401).json({ error: "غير مصرح" });

  jwt.verify(token, JWT_SECRET, (err: any, user: any) => {
    if (err) return res.status(403).json({ error: "انتهت الجلسة" });
    req.user = user;
    next();
  });
};

// --- AUTH ROUTES ---

app.post("/api/auth/register", async (req, res) => {
  const { full_name, email, phone, password } = req.body;
  
  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    const stmt = db.prepare("INSERT INTO users (full_name, email, phone, password_hash) VALUES (?, ?, ?, ?)");
    const result = stmt.run(full_name, email, phone, hashedPassword);
    
    const token = jwt.sign({ id: result.lastInsertRowid, email, full_name }, JWT_SECRET, { expiresIn: '30m' });
    res.json({ token, user: { id: result.lastInsertRowid, full_name, email } });
  } catch (error: any) {
    if (error.message.includes("UNIQUE constraint failed")) {
      return res.status(400).json({ error: "البريد الإلكتروني مسجل مسبقاً" });
    }
    res.status(500).json({ error: "خطأ في الخادم" });
  }
});

app.post("/api/auth/login", async (req, res) => {
  const { email, password } = req.body;
  
  const user = db.prepare("SELECT * FROM users WHERE email = ?").get(email) as any;
  if (!user) return res.status(400).json({ error: "بيانات الدخول غير صحيحة" });

  const validPassword = await bcrypt.compare(password, user.password_hash);
  if (!validPassword) return res.status(400).json({ error: "بيانات الدخول غير صحيحة" });

  const token = jwt.sign({ id: user.id, email: user.email, full_name: user.full_name }, JWT_SECRET, { expiresIn: '30m' });
  res.json({ token, user: { id: user.id, full_name: user.full_name, email: user.email } });
});

// --- CLIENT ROUTES ---

app.get("/api/clients", authenticateToken, (req, res) => {
  const clients = db.prepare("SELECT * FROM clients ORDER BY created_at DESC").all();
  res.json(clients);
});

app.post("/api/clients", authenticateToken, (req, res) => {
  const { full_name, phone, age, governorate, profession, destination_country, status, notes, image_url, follow_up_date } = req.body;
  const stmt = db.prepare(`
    INSERT INTO clients (full_name, phone, age, governorate, profession, destination_country, status, notes, image_url, follow_up_date)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const result = stmt.run(full_name, phone, age, governorate, profession, destination_country, status, notes, image_url, follow_up_date);
  res.json({ id: result.lastInsertRowid });
});

app.put("/api/clients/:id", authenticateToken, (req, res) => {
  const { full_name, phone, age, governorate, profession, destination_country, status, notes, image_url, follow_up_date } = req.body;
  const stmt = db.prepare(`
    UPDATE clients SET full_name=?, phone=?, age=?, governorate=?, profession=?, destination_country=?, status=?, notes=?, image_url=?, follow_up_date=?
    WHERE id = ?
  `);
  stmt.run(full_name, phone, age, governorate, profession, destination_country, status, notes, image_url, follow_up_date, req.params.id);
  res.json({ success: true });
});

app.delete("/api/clients/:id", authenticateToken, (req, res) => {
  db.prepare("DELETE FROM clients WHERE id = ?").run(req.params.id);
  res.json({ success: true });
});

// --- MESSAGE ROUTES ---

app.get("/api/messages", authenticateToken, (req, res) => {
  const messages = db.prepare(`
    SELECT m.*, c.full_name as client_name 
    FROM messages m 
    JOIN clients c ON m.client_id = c.id 
    ORDER BY m.scheduled_datetime ASC
  `).all();
  res.json(messages);
});

app.post("/api/messages", authenticateToken, (req, res) => {
  const { client_id, message_content, scheduled_datetime } = req.body;
  const stmt = db.prepare("INSERT INTO messages (client_id, message_content, scheduled_datetime) VALUES (?, ?, ?)");
  const result = stmt.run(client_id, message_content, scheduled_datetime);
  res.json({ id: result.lastInsertRowid });
});

// --- STATS ROUTE ---

app.get("/api/stats", authenticateToken, (req, res) => {
  const totalClients = db.prepare("SELECT COUNT(*) as count FROM clients").get() as any;
  const contracted = db.prepare("SELECT COUNT(*) as count FROM clients WHERE status = 'تم التعاقد'").get() as any;
  const followingUp = db.prepare("SELECT COUNT(*) as count FROM clients WHERE status = 'تم التواصل' OR status = 'مهتم' OR status = 'منتظر'").get() as any;
  const unsuitable = db.prepare("SELECT COUNT(*) as count FROM clients WHERE status = 'غير مناسب'").get() as any;
  const traveled = db.prepare("SELECT COUNT(*) as count FROM clients WHERE status = 'تم السفر'").get() as any;
  
  const statusDistribution = db.prepare("SELECT status as name, COUNT(*) as value FROM clients GROUP BY status").all();
  const destinationDistribution = db.prepare("SELECT destination_country as name, COUNT(*) as value FROM clients GROUP BY destination_country").all();

  res.json({
    cards: {
      total: totalClients.count,
      contracted: contracted.count,
      followingUp: followingUp.count,
      unsuitable: unsuitable.count,
      traveled: traveled.count
    },
    statusDistribution,
    destinationDistribution
  });
});

// --- MESSAGE SCHEDULER (SIMULATED) ---
setInterval(() => {
  const now = new Date().toISOString();
  const pendingMessages = db.prepare(`
    SELECT m.*, c.phone, c.full_name 
    FROM messages m 
    JOIN clients c ON m.client_id = c.id 
    WHERE m.status = 'قيد الانتظار' AND m.scheduled_datetime <= ?
  `).all(now) as any[];
  
  for (const msg of pendingMessages) {
    console.log(`[WHATSAPP AUTO-SEND] Sending to ${msg.phone} (${msg.full_name}): ${msg.message_content}`);
    
    // In a real production environment, you would use a service like Twilio or UltraMsg:
    /*
    fetch('https://api.ultramsg.com/instanceXXXX/messages/chat', {
      method: 'POST',
      body: JSON.stringify({
        token: 'YOUR_TOKEN',
        to: msg.phone,
        body: msg.message_content
      })
    });
    */

    db.prepare("UPDATE messages SET status = 'تم الإرسال', sent_at = ? WHERE id = ?").run(new Date().toISOString(), msg.id);
  }
}, 60000);

// --- VITE SETUP ---
async function startServer() {
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(path.join(__dirname, "dist")));
    app.get("*", (req, res) => {
      res.sendFile(path.join(__dirname, "dist", "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();
