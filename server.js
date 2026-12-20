
const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const crypto = require("crypto");

const app = express();
const db = new Database("las-vegas.db");

app.use(helmet());
app.use(express.json());
app.use(express.static("public"));

app.use(session({
  secret: process.env.SESSION_SECRET || "CHANGE_THIS_SECRET_BEFORE_DEPLOY",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "strict",
    secure: process.env.NODE_ENV === "production"
  }
}));

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'player',
  credits INTEGER NOT NULL DEFAULT 10000,
  active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS history (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL,
  game TEXT NOT NULL,
  stake INTEGER NOT NULL,
  payout INTEGER NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS bonuses (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL,
  tier INTEGER NOT NULL,
  day TEXT NOT NULL,
  UNIQUE(user_id, tier, day)
);
`);

function admin(req, res, next) {
  if (!req.session.user || req.session.user.role !== "admin") {
    return res.status(403).json({ error: "Admin access required" });
  }
  next();
}

function player(req, res, next) {
  if (!req.session.user) {
    return res.status(401).json({ error: "Login required" });
  }
  next();
}

// Login
app.post("/api/login", (req, res) => {
  const { username, password } = req.body;

  const user = db.prepare(
    "SELECT * FROM users WHERE username=? AND active=1"
  ).get(username);

  if (!user || !bcrypt.compareSync(password, user.password)) {
    return res.status(401).json({ error: "Invalid login" });
  }

  req.session.user = {
    id: user.id,
    username: user.username,
    role: user.role
  };

  res.json({
    username: user.username,
    role: user.role,
    credits: user.credits
  });
});

// Admin creates users
app.post("/api/admin/users", admin, (req, res) => {
  const { username, password } = req.body;

  if (!username || !password || password.length < 12) {
    return res.status(400).json({
      error: "Password must have at least 12 characters"
    });
  }

  try {
    const hash = bcrypt.hashSync(password, 12);

    const result = db.prepare(
      "INSERT INTO users(username,password) VALUES(?,?)"
    ).run(username, hash);

    res.json({ id: result.lastInsertRowid, username });
  } catch {
    res.status(409).json({ error: "Username already exists" });
  }
});

// Admin sees all users
app.get("/api/admin/users", admin, (req, res) => {
  res.json(
    db.prepare(
      "SELECT id,username,role,credits,active FROM users"
    ).all()
  );
});

// Admin manages virtual credits
app.post("/api/admin/credits", admin, (req, res) => {
  const { userId, amount } = req.body;

  if (!Number.isSafeInteger(amount) || amount === 0) {
    return res.status(400).json({ error: "Invalid amount" });
  }

  const result = db.prepare(`
    UPDATE users
    SET credits = credits + ?
    WHERE id = ? AND credits + ? >= 0
  `).run(amount, userId, amount);

  if (!result.changes) {
    return res.status(400).json({ error: "Invalid user or balance" });
  }

  res.json({ success: true });
});

// Player balance
app.get("/api/me", player, (req, res) => {
  const user = db.prepare(
    "SELECT username,credits,role FROM users WHERE id=?"
  ).get(req.session.user.id);

  res.json(user);
});

// Game engine - virtual credits only
const game = db.transaction((userId, name, stake, payout) => {
  const user = db.prepare(
    "SELECT credits FROM users WHERE id=? AND active=1"
  ).get(userId);

  if (!user || stake < 1 || stake > user.credits) {
    throw Error("Invalid stake");
  }

  db.prepare(
    "UPDATE users SET credits=credits-?+? WHERE id=?"
  ).run(stake, payout, userId);

  db.prepare(
    "INSERT INTO history(user_id,game,stake,payout) VALUES(?,?,?,?)"
  ).run(userId, name, stake, payout);
});

// Play
app.post("/api/play", player, (req, res) => {
  const { game: name, stake } = req.body;

  if (!["slots", "dice", "plinko"].includes(name) ||
      !Number.isSafeInteger(stake)) {
    return res.status(400).json({ error: "Invalid game" });
  }

  const user = db.prepare(
    "SELECT credits FROM users WHERE id=?"
  ).get(req.session.user.id);

  if (!user || stake < 1 || stake > user.credits) {
    return res.status(400).json({ error: "Invalid stake" });
  }

  const random = crypto.randomInt(10000);
  let multiplier = 0;

  if (name === "dice" && random < 3333) {
    multiplier = 2.7;
  }

  if (name === "plinko") {
    if (random < 5000) multiplier = 0;
    else if (random < 7500) multiplier = 0.5;
    else if (random < 9000) multiplier = 1;
    else if (random < 9700) multiplier = 2;
    else if (random < 9950) multiplier = 5;
    else multiplier = 10;
  }

  if (name === "slots") {
    if (random < 100) multiplier = 20;
    else if (random < 600) multiplier = 5;
    else if (random < 2000) multiplier = 2;
    else if (random < 4000) multiplier = 0.5;
  }

  const payout = Math.floor(stake * multiplier);

  try {
    game(req.session.user.id, name, stake, payout);

    const balance = db.prepare(
      "SELECT credits FROM users WHERE id=?"
    ).get(req.session.user.id).credits;

    res.json({ payout, balance, multiplier });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

// Player history
app.get("/api/history", player, (req, res) => {
  res.json(
    db.prepare(`
      SELECT game,stake,payout,created_at
      FROM history
      WHERE user_id=?
      ORDER BY id DESC LIMIT 50
    `).all(req.session.user.id)
  );
});

app.listen(process.env.PORT || 3000, () => {
  console.log("LAS VEGAS server started");
});
