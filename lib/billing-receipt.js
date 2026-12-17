// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';

const {createHash, createHmac, timingSafeEqual} = require('node:crypto');
const lifetime = 7 * 24 * 60 * 60;

function sessionId(value, mode) {
  return typeof value === 'string' && /^cs_(live|test)_[A-Za-z0-9]{1,200}$/.test(value) && value.startsWith('cs_'+mode+'_');
}

function cookieName(id) {
  return '__Host-authz-order-' + createHash('sha256').update(id).digest('hex').slice(0,32);
}

function mac(config, id, data) {
  return createHmac('sha256',config.secret)
    .update(JSON.stringify(['authzledger.billing.receipt.v1',config.accountId,config.origin,id,data]))
    .digest('base64url');
}

function issueReceipt(config, id, terms, time) {
  const data = Buffer.from(JSON.stringify([Math.floor(time/1000)+lifetime,...terms])).toString('base64url');
  return cookieName(id)+'='+data+'.'+mac(config,id,data)+'; Path=/; Max-Age='+lifetime+'; Secure; HttpOnly; SameSite=Lax';
}

function readReceipt(config, id, header, time) {
  if (typeof header !== 'string' || header.length > 16384) return null;
  const prefix = cookieName(id)+'=';
  const cookies = header.split(';').map(token => token.trim()).filter(token => token.startsWith(prefix));
  if (cookies.length !== 1) return null;
  const match = /^([A-Za-z0-9_-]{1,2048})\.([A-Za-z0-9_-]{43})$/.exec(cookies[0].slice(prefix.length));
  if (!match || !timingSafeEqual(Buffer.from(mac(config,id,match[1])),Buffer.from(match[2]))) return null;
  try {
    const [expiry,plan,price,product,amount,ui,tax] = JSON.parse(Buffer.from(match[1],'base64url').toString());
    const current = Math.floor(time/1000);
    if (!Number.isSafeInteger(expiry) || expiry <= current || expiry > current+lifetime) return null;
    return {plan,price,product,amount,ui,tax};
  } catch { return null; }
}

module.exports = {sessionId, issueReceipt, readReceipt};
