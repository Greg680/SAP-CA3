const express = require('express');
const auth = require('./auth');
const router = express.Router();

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

module.exports = router;