//runs with: npm run db:init (stop the app first). recreates the tables every time
require('dotenv').config({ quiet: true });
const bcrypt = require('bcryptjs');
const Database = require('../src/database');

//secure: seed passwords come from .env, not the code
const { ADMIN_PASSWORD, USER_PASSWORD } = process.env;
if (!ADMIN_PASSWORD || !USER_PASSWORD) {
  console.error('ADMIN_PASSWORD and USER_PASSWORD must be set in .env');
  process.exit(1);
}
const COST = Number(process.env.BCRYPT_COST) || 12;

const db = Database.getInstance();
db.exec(`
  DROP TABLE IF EXISTS comments;
  DROP TABLE IF EXISTS posts;
  DROP TABLE IF EXISTS users;

  CREATE TABLE users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    email         TEXT    NOT NULL,
    role          TEXT    NOT NULL DEFAULT 'user',
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until  INTEGER,
    created_at    TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE posts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title      TEXT    NOT NULL,
    body       TEXT    NOT NULL,
    created_at TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE comments (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id    INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    body       TEXT    NOT NULL,
    created_at TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
`);

//Secure: only a bcrypt hash of each password is stored
const addUser = db.prepare('INSERT INTO users (username, password_hash, email, role) VALUES (?, ?, ?, ?)');
const addPost = db.prepare('INSERT INTO posts (user_id, title, body) VALUES (?, ?, ?)');
const addComment = db.prepare('INSERT INTO comments (post_id, user_id, body) VALUES (?, ?, ?)');

addUser.run('admin', bcrypt.hashSync(ADMIN_PASSWORD, COST), 'admin@blog.local', 'admin');
const brian = addUser.run('brian', bcrypt.hashSync(USER_PASSWORD, COST), 'brian@blog.local', 'user').lastInsertRowid;
const greg = addUser.run('greg', bcrypt.hashSync(USER_PASSWORD, COST), 'greg@blog.local', 'user').lastInsertRowid;

const post = addPost.run(brian, 'Welcome to my Blog', 'This is the first post.').lastInsertRowid;
addPost.run(greg, 'Notes on web security', 'Always check before you click phishig links');
addComment.run(post, greg, 'Great to be here!');
console.log('Database created');