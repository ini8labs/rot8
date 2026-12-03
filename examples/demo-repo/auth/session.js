// Issues short-lived session tokens (example)
const jwt = require('jsonwebtoken');

function issue(user, privateKey) {
  return jwt.sign({ sub: user.id }, privateKey, { algorithm: 'RS256', expiresIn: '15m' });
}

module.exports = { issue };
