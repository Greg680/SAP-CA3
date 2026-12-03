const Database = require('./database');

class UserRepository {
  constructor(db) {
    this.db = db;
  }

  //insecure user is put straight into SQL string. *SQL injection*
  // username  admin' --  turns the rest of the query into a comment so the password check is skipped.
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
}
module.exports = new UserRepository(Database.getInstance());