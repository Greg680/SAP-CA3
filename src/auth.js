const bcrypt = require('bcryptjs');
const { users } = require('./repo');
const COST = Number(process.env.BCRYPT_COST) || 12;

//used when the username doesnt exist, so a wrong username takes as long as a wrong password would take to process.
const DUMMY_HASH = bcrypt.hashSync('dummy-password', COST);
//The password policy is based on NIST SP 800-63B (US Government standard): length over complexity, block common passwords
const COMMON_PASSWORDS = ['password1234', '123456789012', 'qwertyuiop12', 'iloveyou1234', 'admin1234567', 'letmein12345'];

class AuthService {
  constructor(users) {
    this.users = users;
  }

  //secure: bcrypt compare and one generic message, so attackers cant tell which usernames exist / a locked account is refused even with the right password.
  async login(username, password) {
    const user = this.users.findByUsername(username);
    const ok = await bcrypt.compare(password, user ? user.password_hash : DUMMY_HASH);

    //lock has run out, start counting again
    if (user && user.locked_until && user.locked_until <= Date.now()) {
      this.users.resetFailedLogins(user.id);
      user.failed_attempts = 0;
      user.locked_until = null;
    }
    if (user && user.locked_until && user.locked_until > Date.now()) {
      return { error: 'Invalid username or password.', locked: true };
    }
    if (!user || !ok) {
      if (user) {
        this.users.recordFailedLogin(user.id);
        if (user.failed_attempts + 1 >= 5) return { error: 'Invalid username or password.', locked: true };
      }
      return { error: 'Invalid username or password.' };
    }
    this.users.resetFailedLogins(user.id);
    return { user };
  }

  checkPassword(password) {
    if (password.length < 12 || password.length > 64) return 'Password must be 12 to 64 characters long.';
    if (COMMON_PASSWORDS.includes(password.toLowerCase())) return 'That password is too common, choose another.';
    return null;
  }

  //secure: input is validated and the password is hashed with bcrypt before saving
  async register(username, password, email) {
    if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) return { error: 'Username must be 3 to 20 letters, numbers or _.' };
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 100) return { error: 'Enter a valid email address.' };
    const passwordError = this.checkPassword(password);
    if (passwordError) return { error: passwordError };
    if (this.users.findByUsername(username)) return { error: 'That username is already taken.' };

    const hash = await bcrypt.hash(password, COST);
    this.users.create(username, hash, email);
    return {};
  }
}

module.exports = new AuthService(users);