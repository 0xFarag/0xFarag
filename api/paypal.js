// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';
module.exports = require('../lib/paypal').handler();
module.exports.config = {api:{bodyParser:false}};
