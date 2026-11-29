// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';

// The storefront advertises CHF prices excluding any applicable tax. This checks the
// price presentation, independently of a customer's tax liability or tax registration.
function supportsAdvertisedTaxBehavior(price, taxSettings) {
  switch (price?.tax_behavior) {
    case 'exclusive':
      return true;
    case 'unspecified':
    case null:
      // The account default applies. Stripe's currency-dependent default is inclusive for CHF.
      return taxSettings?.object === 'tax.settings' && typeof price.livemode === 'boolean' &&
        taxSettings.livemode === price.livemode && taxSettings.defaults?.tax_behavior === 'exclusive';
    default:
      return false;
  }
}

function hasInvoiceHistory(portalConfiguration) {
  return portalConfiguration?.features?.invoice_history?.enabled === true;
}

module.exports = {supportsAdvertisedTaxBehavior, hasInvoiceHistory};
