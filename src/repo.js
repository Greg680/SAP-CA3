//where communicateion with the db happens
const Database = require('./database');
class UserRepository {
  constructor(db) {
    this.db = db;
  }

  //insecure user is put straight into SQL string. *SQL injection*. use admin' in username to turn the rest of the query into a comment
  findByCredentials(username, password) {
    const sql = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
    return this.db.prepare(sql).get();
  }

  //sql injection
  findByUsername(username) {
    return this.db.prepare(`SELECT * FROM users WHERE username = '${username}'`).get();
  }

  //sql injection and plain text password
  create(username, password, email) {
    const sql = `INSERT INTO users (username, password, email, role)
                 VALUES ('${username}', '${password}', '${email}', 'user')`;
    return this.db.prepare(sql).run();
  }

  //insecure: returns every column including passwords *sensitive data exposure*
  findAll() {
    return this.db.prepare('SELECT * FROM users ORDER BY id').all();
  }

  deleteById(id) {
    return this.db.prepare('DELETE FROM users WHERE id = ?').run(id);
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
      SELECT posts.id, posts.title, posts.body, users.username AS author, posts.created_at
      FROM posts JOIN users ON users.id = posts.user_id
      WHERE posts.id = ?`).get(id);
  }
  
  //insecure: ' UNION SELECT id, username, password, email, role FROM users --   lists every user and password. "' UNION SELECT id,username, password, email, role FROM users --" will list all users and passwords.
  search(term) {
    const sql = `
      SELECT posts.id, posts.title, posts.body, users.username AS author, posts.created_at
      FROM posts JOIN users ON users.id = posts.user_id
      WHERE posts.title LIKE '%${term}%' OR posts.body LIKE '%${term}%'`;
    return this.db.prepare(sql).all();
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