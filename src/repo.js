//where communication with the db happens
//secure: every query uses the placeholder: ?, so user input is always treated as data, never as SQL
const Database = require('./database');

class UserRepository {
  constructor(db) {
    this.db = db;
  }

  findByUsername(username) {
    return this.db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  }

  create(username, passwordHash, email) {
    return this.db.prepare('INSERT INTO users (username, password_hash, email, role) VALUES (?, ?, ?, ?)')
      .run(username, passwordHash, email, 'user');
  }

  //secure: only the columns that are needed are returned and not the passwords hash
  findAll() {
    return this.db.prepare('SELECT id, username, email, role, created_at FROM users ORDER BY id').all();
  }

  deleteById(id) {
    return this.db.prepare('DELETE FROM users WHERE id = ?').run(id);
  }
  
  //secure: account lockout. 5 failed logins 15 min timeout
  recordFailedLogin(id) {
    this.db.prepare('UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = ?').run(id);
    this.db.prepare('UPDATE users SET locked_until = ? WHERE id = ? AND failed_attempts >= 5')
      .run(Date.now() + 15 * 60 * 1000, id);
  }

  resetFailedLogins(id) {
    this.db.prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?').run(id);
  }
}

class PostRepository {
  constructor(db) {
    this.db = db;
  }

  findAll() {
    return this.db.prepare(`
      SELECT posts.id, posts.title, posts.body, users.username AS author, posts.created_at
      FROM posts JOIN users ON users.id = posts.user_id
      ORDER BY posts.id DESC`).all();
  }

  findById(id) {
    return this.db.prepare(`
      SELECT posts.id, posts.user_id, posts.title, posts.body, users.username AS author, posts.created_at
      FROM posts JOIN users ON users.id = posts.user_id
      WHERE posts.id = ?`).get(id);
  }

  //secure: the search term is a parameter. when % and _ is used they get a ! in front of them so they are searched for literally.
  search(term) {
    const pattern = '%' + term.replace(/[!%_]/g, '!$&') + '%';
    return this.db.prepare(`
      SELECT posts.id, posts.title, posts.body, users.username AS author, posts.created_at
      FROM posts JOIN users ON users.id = posts.user_id
      WHERE posts.title LIKE ? ESCAPE '!' OR posts.body LIKE ? ESCAPE '!'`).all(pattern, pattern);
  }

  create(userId, title, body) {
    return this.db.prepare('INSERT INTO posts (user_id, title, body) VALUES (?, ?, ?)').run(userId, title, body);
  }

  deleteById(id) {
    return this.db.prepare('DELETE FROM posts WHERE id = ?').run(id);
  }

  findComments(postId) {
    return this.db.prepare(`
      SELECT comments.body, users.username AS author, comments.created_at
      FROM comments JOIN users ON users.id = comments.user_id
      WHERE comments.post_id = ? ORDER BY comments.id`).all(postId);
  }

  addComment(postId, userId, body) {
    return this.db.prepare('INSERT INTO comments (post_id, user_id, body) VALUES (?, ?, ?)').run(postId, userId, body);
  }
}

const db = Database.getInstance();
module.exports = {
  users: new UserRepository(db),
  posts: new PostRepository(db)
};