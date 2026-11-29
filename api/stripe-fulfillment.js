// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';

const {makeFulfillment} = require('../lib/stripe-fulfillment');

module.exports = makeFulfillment();
module.exports.config = {api: {bodyParser: false}};
