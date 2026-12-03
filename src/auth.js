const userRepo = require('./userRepo');

class AuthService {
  constructor(users) {
    this.users = users;
  }

  login(username, password) {
    const user = this.users.findByCredentials(username, password);
    if (user) return { user };

    //insecure: different messages expose which usernames exist.
    const exists = this.users.findByUsername(username);
    return { error: exists ? 'Incorrect password for this user.' : `User "${username}" does not exist.` };
  }

  //no input validation and no password policy
  register(username, password, email) {
    if (this.users.findByUsername(username)) {
      return { error: 'That username is already taken.' };
    }
    this.users.create(username, password, email);
    return {};
  }
}

module.exports = new AuthService(userRepo);