const express = require('express');
const auth = require('./auth');
const rateLimit = require('express-rate-limit');
const { users, posts } = require('./repo');
const { events } = require('./security');
const router = express.Router();

//secure: Another limiter 10 attempts per IP and then a 15 min timeout
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  handler: (req, res) => {
    events.record('rate_limited', 'HIGH', req, { path: req.path });
    res.status(429).render('login', { title: 'Log in', error: 'Too many login attempts. Try again in 15 minutes.' });
  }
});

function requireLogin(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  next();
}

//secure: the role only comes from the session on the server and never from the URL.
function requireRole(role) {
  return (req, res, next) => {
    if (!req.session.user || req.session.user.role !== role) {
      events.record('access_denied', 'MEDIUM', req, { path: req.path });
      return res.status(403).render('error', { title: 'Forbidden', message: 'You do not have access to this page.' });
    }
    next();
  };
}

//secure: rejects empty or too long input (input validation)
function validText(value, max) {
  return typeof value === 'string' && value.trim().length > 0 && value.length <= max;
}

//login
router.get('/login', (req, res) => {
  res.render('login', { title: 'Log in', error: null });
});

router.post('/login', loginLimiter, async (req, res) => {
  const username = String(req.body.username || '');
  const result = await auth.login(username, String(req.body.password || ''));

  if (result.error) {
    events.record('login_failure', 'LOW', req, { username });
    if (result.locked) events.record('account_locked', 'HIGH', req, { username });
    return res.status(401).render('login', { title: 'Log in', error: result.error });
  }

  //secure: new session ID after login, so old ID cant be used by attacker
  await new Promise((resolve, reject) => req.session.regenerate(err => (err ? reject(err) : resolve())));
  const { id, role } = result.user;
  req.session.user = { id, username: result.user.username, role };
  req.session.loginTime = Date.now();
  events.record('login_success', 'LOW', req);
  res.redirect('/');
});

//register
router.get('/register', (req, res) => {
  res.render('register', { title: 'Register', error: null });
});

router.post('/register', async (req, res) => {
  const { username = '', password = '', email = '' } = req.body;
  const result = await auth.register(String(username), String(password), String(email));

  if (result.error) {
    events.record('validation_failure', 'LOW', req, { form: 'register', reason: result.error });
    return res.status(400).render('register', { title: 'Register', error: result.error });
  }
  events.record('user_registered', 'LOW', req, { username });
  res.redirect('/login');
});

//secure: logout is a POST (with synchronzier token), the session is destroyed and cookie removerd
router.post('/logout', (req, res) => {
  events.record('logout', 'LOW', req);
  req.session.destroy(() => {
    res.clearCookie('sid');
    res.redirect('/login');
  });
});

//posts and comments
router.get('/posts', (req, res) => {
  res.render('posts', { title: 'Posts', posts: posts.findAll() });
});

router.post('/posts', requireLogin, (req, res) => {
  const { title, body } = req.body;
  if (!validText(title, 100) || !validText(body, 5000)) {
    events.record('validation_failure', 'LOW', req, { form: 'post' });
    return res.status(400).render('error', { title: 'Invalid post', message: 'Title (max 100) and body (max 5000) are required.' });
  }
  const result = posts.create(req.session.user.id, title, body);
  res.redirect(`/posts/${result.lastInsertRowid}`);
});

router.get('/posts/:id', (req, res) => {
  const post = posts.findById(req.params.id);
  if (!post) {
    return res.status(404).render('error', { title: 'Not found', message: 'Post not found.' });
  }
  res.render('post', { title: post.title, post, comments: posts.findComments(post.id) });
});

router.post('/posts/:id/comments', requireLogin, (req, res) => {
  if (!posts.findById(req.params.id)) {
    return res.status(404).render('error', { title: 'Not found', message: 'Post not found.' });
  }
  if (!validText(req.body.body, 1000)) {
    events.record('validation_failure', 'LOW', req, { form: 'comment' });
    return res.status(400).render('error', { title: 'Invalid comment', message: 'Comment is required (max 1000 characters).' });
  }
  posts.addComment(req.params.id, req.session.user.id, req.body.body);
  res.redirect(`/posts/${req.params.id}`);
});

//SECURE: only the owner of the post or an admin can delete it
router.post('/posts/:id/delete', requireLogin, (req, res) => {
  const post = posts.findById(req.params.id);
  if (!post) {
    return res.status(404).render('error', { title: 'Not found', message: 'Post not found.' });
  }
  const user = req.session.user;
  if (post.user_id !== user.id && user.role !== 'admin') {
    events.record('access_denied', 'MEDIUM', req, { action: 'delete post', postId: post.id });
    return res.status(403).render('error', { title: 'Forbidden', message: 'You can only delete your own posts.' });
  }
  posts.deleteById(post.id);
  events.record('post_deleted', 'LOW', req, { postId: post.id });
  res.redirect('/posts');
});

//search
router.get('/search', (req, res) => {
  const q = String(req.query.q || '').slice(0, 100);
  res.render('search', { title: 'Search', q, results: q ? posts.search(q) : [] });
});

//admin
router.get('/admin', requireRole('admin'), (req, res) => {
  res.render('admin', { title: 'Admin', users: users.findAll() });
});

router.post('/admin/users/:id/delete', requireRole('admin'), (req, res) => {
  users.deleteById(req.params.id);
  events.record('admin_user_deleted', 'MEDIUM', req, { deletedUserId: req.params.id });
  res.redirect('/admin');
});

//Secure: admin only, and findAll() no longer returns passwords
router.get('/api/users', requireRole('admin'), (req, res) => {
  res.json(users.findAll().map(({ id, username, role }) => ({ id, username, role })));
});

module.exports = router;