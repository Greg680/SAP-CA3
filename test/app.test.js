//Functional and security tests for the secure branch. Run with: npm test. testing for functionality and security, uses an in-memory db so the real db isnt affected.
//the tests use an in-memory database, so the real db/blog.db is never changed
const request = require('supertest');

process.env.DB_FILE = ':memory:';
process.env.SESSION_SECRET = 'test-secret';
process.env.ADMIN_PASSWORD = 'AdminTestPass123';
process.env.USER_PASSWORD = 'UserTestPass123';
process.env.BCRYPT_COST = '4'; // low for faster testing

jest.spyOn(console, 'log').mockImplementation(() => {});
jest.spyOn(console, 'warn').mockImplementation(() => {});
require('../db/init');
const app = require('../app');
const Database = require('../src/database');

//reads the hidden CSRF (synchronizer) token out of a page
async function getToken(agent, url = '/login') {
  const res = await agent.get(url);
  return res.text.match(/name="_csrf" value="([^"]+)"/)[1];
}

async function login(agent, username, password) {
  const _csrf = await getToken(agent);
  return agent.post('/login').type('form').send({ username, password, _csrf });
}

function sessionId(res) {
  const cookie = (res.headers['set-cookie'] || []).find(c => c.startsWith('sid='));
  return cookie && cookie.split(';')[0];
}

//!REMINDER!!: the login rate limit is 10 attempts per IP, the tests use exactly 10 logins before the rate limit test
describe('Functional (use cases)', () => {
  const brian = request.agent(app);

  test('UC1 home, posts and search pages load', async () => {
    expect((await request(app).get('/')).status).toBe(200);
    expect((await request(app).get('/posts')).status).toBe(200);
    expect((await request(app).get('/search')).status).toBe(200);
  });

  test('UC2 a visitor can register with a valid password', async () => {
    const agent = request.agent(app);
    const _csrf = await getToken(agent, '/register');
    const res = await agent.post('/register').type('form')
      .send({ username: 'newuser', email: 'new@blog.local', password: 'LongEnoughPass99', _csrf });
    expect(res.status).toBe(302);
    expect(res.headers.location).toBe('/login');
  });

  test('UC2 registration rejects short and common passwords', async () => {
    const agent = request.agent(app);
    const _csrf = await getToken(agent, '/register');
    const short = await agent.post('/register').type('form')
      .send({ username: 'shorty', email: 's@blog.local', password: 'short', _csrf });
    expect(short.status).toBe(400);
    const common = await agent.post('/register').type('form')
      .send({ username: 'common', email: 'c@blog.local', password: 'password1234', _csrf });
    expect(common.status).toBe(400);
  });

  test('UC3 a user can log in and the session ID changes (no session fixation)', async () => {
    const before = sessionId(await brian.get('/login'));
    const res = await login(brian, 'brian', 'UserTestPass123');
    expect(res.status).toBe(302);
    expect(sessionId(res)).toBeDefined();
    expect(sessionId(res)).not.toBe(before);
  });

  test('UC4 a logged in user can write a post and comment on it', async () => {
    const _csrf = await getToken(brian, '/posts');
    const post = await brian.post('/posts').type('form').send({ title: 'Test post', body: 'Hello world', _csrf });
    expect(post.status).toBe(302);
    const url = post.headers.location;

    await brian.post(url + '/comments').type('form').send({ body: 'Nice post', _csrf });
    const page = await brian.get(url);
    expect(page.text).toContain('Hello world');
    expect(page.text).toContain('Nice post');
  });

  test('UC5 search finds a post', async () => {
    const res = await request(app).get('/search?q=Test post');
    expect(res.text).toContain('Test post');
  });

  test('UC6 logout is POST only and ends the session', async () => {
    expect((await brian.get('/logout')).status).toBe(404);
    const _csrf = await getToken(brian, '/posts');
    const res = await brian.post('/logout').type('form').send({ _csrf });
    expect(res.status).toBe(302);
    const after = await brian.get('/posts');
    expect(after.text).not.toContain('Logged in as');
  });
});

describe('Security', () => {
  const greg = request.agent(app);

  test('SQL injection in login does not log in', async () => {
    const res = await login(request.agent(app), "admin' --", 'anything');
    expect(res.status).toBe(401);
    expect(res.text).toContain('Invalid username or password.');
  });

  test('UNION SQL injection in search does not leak users', async () => {
    const q = "' UNION SELECT id, username, password_hash, email, role FROM users --";
    const res = await request(app).get('/search?q=' + encodeURIComponent(q));
    expect(res.status).toBe(200);
    expect(res.text).not.toContain('$2');
    expect(res.text).not.toContain('admin@blog.local');
  });

  test('reflected XSS in search is HTML encoded', async () => {
    const res = await request(app).get('/search?q=' + encodeURIComponent('<script>alert(1)</script>'));
    expect(res.text).not.toContain('<script>alert(1)</script>');
    expect(res.text).toContain('&lt;script&gt;');
  });

  test('stored XSS in a post is HTML encoded', async () => {
    await login(greg, 'greg', 'UserTestPass123');
    const _csrf = await getToken(greg, '/posts');
    const post = await greg.post('/posts').type('form')
      .send({ title: 'xss', body: '<img src=x onerror=alert(1)>', _csrf });
    const page = await greg.get(post.headers.location);
    expect(page.text).not.toContain('<img src=x onerror=alert(1)>');
    expect(page.text).toContain('&lt;img src=x onerror=alert(1)&gt;');
  });

  test('security headers are set and X-Powered-By is removed', async () => {
    const res = await request(app).get('/');
    expect(res.headers['content-security-policy']).toContain("script-src 'self'");
    expect(res.headers['x-frame-options']).toBe('DENY');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['referrer-policy']).toBe('no-referrer');
    expect(res.headers['strict-transport-security']).toBeDefined();
    expect(res.headers['x-powered-by']).toBeUndefined();
  });

  test('session cookie is HttpOnly and SameSite=Strict', async () => {
    const res = await request(app).get('/login');
    const cookie = res.headers['set-cookie'].find(c => c.startsWith('sid='));
    expect(cookie).toContain('HttpOnly');
    expect(cookie).toContain('SameSite=Strict');
  });

  test('POST without a CSRF token or with a wrong one gets 403', async () => {
    const agent = request.agent(app);
    await agent.get('/login');
    const none = await agent.post('/login').type('form').send({ username: 'brian', password: 'x' });
    expect(none.status).toBe(403);
    const wrong = await agent.post('/login').type('form').send({ username: 'brian', password: 'x', _csrf: 'fake' });
    expect(wrong.status).toBe(403);
  });

  test('/api/users needs admin and never returns passwords', async () => {
    expect((await request(app).get('/api/users')).status).toBe(403);
    expect((await request(app).get('/admin?role=admin')).status).toBe(403);

    const admin = request.agent(app);
    await login(admin, 'admin', 'AdminTestPass123');
    const res = await admin.get('/api/users');
    expect(res.status).toBe(200);
    for (const user of res.body) {
      expect(Object.keys(user).sort()).toEqual(['id', 'role', 'username']);
    }
  });

  test('a user cannot delete another user\'s post (IDOR)', async () => {
    const _csrf = await getToken(greg, '/posts');
    const res = await greg.post('/posts/1/delete').type('form').send({ _csrf });
    expect(res.status).toBe(403);
    expect((await request(app).get('/posts/1')).status).toBe(200);
  });

  test('passwords are stored as bcrypt hashes, not plain text', () => {
    const rows = Database.getInstance().prepare('SELECT password_hash FROM users').all();
    for (const row of rows) expect(row.password_hash).toMatch(/^\$2[aby]\$/);
  });

  test('account locks after 5 failed logins, even the right password is refused', async () => {
    const agent = request.agent(app);
    for (let i = 0; i < 5; i++) {
      const res = await login(agent, 'newuser', 'WrongPassword!!');
      expect(res.status).toBe(401);
    }
    const res = await login(agent, 'newuser', 'LongEnoughPass99');
    expect(res.status).toBe(401);
    expect(res.text).toContain('Invalid username or password.');
    const user = Database.getInstance().prepare('SELECT locked_until FROM users WHERE username = ?').get('newuser');
    expect(user.locked_until).toBeGreaterThan(Date.now());
  });

  test('login is rate limited after 10 attempts from one IP', async () => {
    const res = await login(request.agent(app), 'brian', 'wrong');
    expect(res.status).toBe(429);
  });
});

afterAll(() => {
  Database.getInstance().close();
});