//the whole app share one db connection
const path = require('path');
const SQLite = require('better-sqlite3');
const DB_FILE = process.env.DB_FILE || path.join(__dirname, '..', 'db', 'blog.db'); //? const DB_FILE = path.join(__dirname, '..', 'db', 'blog.db');

class Database {
  static instance = null;

  static getInstance() {
    if (!Database.instance) {
      Database.instance = new SQLite(DB_FILE);
      Database.instance.pragma('foreign_keys = ON');
    }
    return Database.instance;
  }
}

module.exports = Database;