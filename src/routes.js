const express = require('express');
const auth = require('./auth');
const { users, posts } = require('./repo');
const router = express.Router();

function requireLogin(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  next();
}

//insecure: this allows ?role=admin from the url so that anyone can open the admin page.
function requireRole(role) {
  return (req, res, next) => {
    const currentRole = req.query.role || (req.session.user && req.session.user.role);
    if (currentRole !== role) {
      return res.status(403).render('error', { title: 'Forbidden', message: 'You do not have access to this page.', stack: null });
    }
    next();
  };
}

//login
router.get('/login', (req, res) => {
  res.render('login', { title: 'Log in', error: null });
});

router.post('/login', (req, res) => {
  const result = auth.login(req.body.username, req.body.password);

  if (result.error) {
    return res.status(401).render('login', { title: 'Log in', error: result.error });
  }

  //insecure: the session ID isnt changed after login
  const { id, username, role } = result.user;
  req.session.user = { id, username, role };
  res.redirect('/');
});

//register
router.get('/register', (req, res) => {
  res.render('register', { title: 'Register', error: null });
});

router.post('/register', (req, res) => {
  const { username, password, email } = req.body;
  const result = auth.register(username, password, email);

  if (result.error) {
    return res.status(400).render('register', { title: 'Register', error: result.error });
  }
  res.redirect('/login');
});

//insecure: when loggin out session isnt gone on the server
router.get('/logout', (req, res) => {
  req.session.user = null;
  res.redirect('/login');
});

//posts and comments
router.get('/posts', (req, res) => {
  res.render('posts', { title: 'Posts', posts: posts.findAll() });
});

router.post('/posts', requireLogin, (req, res) => {
  const result = posts.create(req.session.user.id, req.body.title, req.body.body);
  res.redirect(`/posts/${result.lastInsertRowid}`);
});

router.get('/posts/:id', (req, res) => {
  const post = posts.findById(req.params.id);
  if (!post) {
    return res.status(404).render('error', { title: 'Not found', message: 'Post not found.', stack: null });
  }
  res.render('post', { title: post.title, post, comments: posts.findComments(post.id) });
});

router.post('/posts/:id/comments', requireLogin, (req, res) => {
  posts.addComment(req.params.id, req.session.user.id, req.body.body);
  res.redirect(`/posts/${req.params.id}`);
});

//insecure: any logged-in user can delete ANY post, not just their own *IDOR*
router.post('/posts/:id/delete', requireLogin, (req, res) => {
  posts.deleteById(req.params.id);
  res.redirect('/posts');
});

//search
router.get('/search', (req, res) => {
  const q = req.query.q || '';
  res.render('search', { title: 'Search', q, results: q ? posts.search(q) : [] });
});
//admin
router.get('/admin', requireRole('admin'), (req, res) => {
  res.render('admin', { title: 'Admin', users: users.findAll() });
});

router.post('/admin/users/:id/delete', requireRole('admin'), (req, res) => {
  users.deleteById(req.params.id);
  res.redirect('/admin');
});

//INSECURE no login needed and each column is returned.
router.get('/api/users', (req, res) => {
  res.json(users.findAll());
});

module.exports = router;