/**
 * Titles, impact and next step in words for a non-technical reader. A finding with no entry here keeps its own title, and
 * its impact and next step come from the plain-language guidance every finding already has.
 */
import type { Category, Finding } from './types';

export type Area = 'Using the site' | 'Security' | 'Privacy and compliance';
export interface Wording { title: string; impact?: string; next?: string; area: Area; owner: string }

const DEV = 'Web developer';
const HOST = 'Hosting or platform team';

const BY_CATEGORY: Record<Category, { area: Area; owner: string }> = {
  layout: { area: 'Using the site', owner: DEV }, a11y: { area: 'Using the site', owner: DEV },
  fiori: { area: 'Using the site', owner: 'SAP developer' }, salesforce: { area: 'Security', owner: 'Salesforce administrator' },
  headers: { area: 'Security', owner: HOST }, cors: { area: 'Security', owner: DEV }, dom: { area: 'Security', owner: DEV },
  secrets: { area: 'Security', owner: DEV }, api: { area: 'Security', owner: DEV }, ai: { area: 'Security', owner: DEV },
  pci: { area: 'Privacy and compliance', owner: DEV }, hipaa: { area: 'Privacy and compliance', owner: DEV }, gdpr: { area: 'Privacy and compliance', owner: DEV },
};

type Entry = [title: string, impact?: string, next?: string, owner?: string];

/** Keyed by finding ID, without the -desktop / -mobile ending. */
const BY_ID: Record<string, Entry> = {
  'headers/csp-missing': ['No rule limits which scripts may run', 'If an attacker manages to slip a script into a page, the browser will run it.', 'Add a Content-Security-Policy at the host.'],
  'headers/hsts-missing': ['Secure connections are not enforced', 'A first visit on an unsafe network can be pushed onto an unencrypted connection.', 'Turn on HTTP Strict Transport Security.'],
  'headers/hsts-weak': ['Secure connections are not remembered for long', 'A later visit on an unsafe network can be pushed onto an unencrypted connection.', 'Set HTTP Strict Transport Security to at least six months.'],
  'headers/xfo-missing': ['Other sites can put this one inside their own', 'A visitor can be tricked into clicking something they cannot see.', 'Block framing with a frame-ancestors rule.'],
  'headers/xcto-missing': ['Browsers may guess what a file is', 'Low. A file could be treated as something that runs.', 'Add the “nosniff” header.'],
  'headers/referrer-policy-missing': ['Full page addresses may be passed to other sites', 'Matters when addresses carry personal details.', 'Set a Referrer-Policy.'],
  'headers/cookie-flags': ['A cookie is missing a safety setting', 'The cookie is easier to steal or misuse.', 'Set Secure, HttpOnly and SameSite on it.', DEV],
  'headers/exposed-env': ['A file of passwords and keys can be downloaded', 'Anyone can read them and use them.', 'Remove the file and replace every key in it today.'],
  'headers/exposed-git': ['The source code history can be downloaded', 'Anyone can read the code and anything secret ever committed to it.', 'Block access to the .git folder and replace any keys in it.'],
  'headers/exposed-sourcemap': ['The original source code can be read', 'Makes it easier for an attacker to study the site.', 'Stop publishing source maps.', DEV],
  'headers/private-data-in-page': ['Personal details are included in the page source', 'Anyone who views the page can read them.', 'Send only the fields the page shows.', DEV],
  'dom/vulnerable-library': ['A component has published security holes', 'Known weaknesses could be used against visitors. Bydor read the version number only and did not test whether the site is exposed.', 'Update the component and retest.'],
  'api/cache-or-nosniff': ['A data feed is missing a safety setting', 'Low. A browser may store it or guess its type.', 'Add the missing header to data replies.'],
  'api/unauth-endpoint': ['Data can be fetched without signing in', 'Anyone who knows the address can read it.', 'Require sign-in on this address.'],
  'api/sensitive-field-leak': ['A data feed returns private fields', 'Private details reach people who should not have them.', 'Return only the fields the page needs.'],
  'cors/unauth-secrets': ['Secrets can be read without signing in', 'Anyone can collect them and use them.', 'Remove them from the reply and replace them.'],
  'cors/unauth-pii': ['Personal details can be read without signing in', 'A data breach risk.', 'Require sign-in on this address.'],
  'layout/obscured': ['Something covers a button or link', 'Visitors cannot use it until the thing covering it is closed or moved.', 'Move or resize whatever is covering it.'],
  'layout/overflow': ['A page scrolls sideways', 'Content is cut off or awkward to read.', 'Make the widest element fit the screen.'],
  'layout/broken-images': ['Some pictures are missing', 'Visitors see empty boxes.', 'Restore the files or remove the empty boxes.', 'Content editor'],
  'layout/console-errors': ['The page reports errors while loading', 'Something on the page may not work as intended.', 'Ask a developer to clear the errors.'],
  'layout/http-5xx': ['The server fails on some requests', 'Parts of the page do not load or do not work.', 'Find the failing request in the server logs and fix it.'],
  'layout/main-status': ['The page itself does not load properly', 'Visitors see an error.', 'Check the deployment and the address.'],
  'layout/broken-link': ['A link leads nowhere', 'Visitors reach an error page.', 'Fix or remove the link.', 'Content editor'],
  'layout/page-unreachable': ['A linked page could not be loaded', 'Visitors may not be able to open it.', 'Check that the page finishes loading.'],
  'a11y/wcag-summary': ['Smaller accessibility points', 'Screen reader and keyboard users may find the pages harder to use.', 'Review these when convenient.'],
  'a11y/not-analyzed': ['A page could not be checked for accessibility', 'Unknown until it is checked.', 'Check this page by hand.'],
  'gdpr/pre-consent-tracker': ['Visitors are tracked before they agree', 'A privacy law risk.', 'Load trackers only after consent.'],
  'gdpr/tracker-despite-gpc': ['Trackers ignore the browser’s opt-out signal', 'A privacy law risk in some US states.', 'Stop these trackers when the signal is present.'],
  'hipaa/cacheable-portal-page': ['A patient or signed-in page may be saved by the browser', 'The next person on a shared computer could see it.', 'Tell the browser not to store these pages.'],
  'hipaa/third-party-tracker': ['A tracker runs on a patient or signed-in page', 'Health information may reach another company.', 'Remove the tracker from these pages.'],
  'hipaa/phi-in-url-or-console': ['Patient details appear in addresses or logs', 'They are recorded in places that are not protected.', 'Keep patient details out of addresses and logs.'],
  'payment/raw-card-input': ['Card numbers are typed into your own page', 'Widens what your business must secure under card rules.', 'Use the payment provider’s hosted fields.'],
  'payment/insecure-checkout': ['Checkout is not fully encrypted', 'Card details could be intercepted.', 'Serve the whole checkout over HTTPS.'],
};

/** Accessibility rules met most often, keyed by the rule name in the finding. */
const BY_RULE: Record<string, Entry> = {
  'color-contrast': ['Some text is too faint to read comfortably', 'People with weak eyesight, or in bright light, may struggle to read it.', 'Use darker text or a lighter background.', 'Web designer'],
  'label-content-name-mismatch': ['A control is hard to use by voice', 'People who speak commands may say what they see and get no response.', 'Name each control after the words it shows.'],
  'image-alt': ['Pictures have no description', 'People who cannot see them get nothing in their place.', 'Add a short description to each picture.', 'Content editor'],
  'link-name': ['A link does not say where it goes', 'Screen reader users hear only “link”.', 'Give each link text or a name.'],
  'button-name': ['A button does not say what it does', 'Screen reader users hear only “button”.', 'Give each button text or a name.'],
  label: ['A form field has no label', 'Some people cannot tell what to type into it.', 'Add a visible label to the field.'],
  'document-title': ['A page has no title', 'People cannot tell tabs apart, and search results read badly.', 'Add a title to the page.'],
  'html-has-lang': ['The page does not say which language it is in', 'Screen readers may pronounce it wrongly.', 'Set the page language.'],
  list: ['A list is built wrongly', 'Screen readers may not announce it as a list.', 'Put only list items directly inside lists.'],
  listitem: ['A list item sits outside any list', 'Screen readers may not announce it as part of a list.', 'Wrap list items in a list.'],
  'select-name': ['A drop-down has no label', 'Some people cannot tell what it is for.', 'Add a visible label to the drop-down.'],
  'frame-title': ['An embedded frame has no name', 'Screen reader users cannot tell what is inside it.', 'Give each frame a title.'],
  'meta-viewport': ['Visitors are stopped from zooming in', 'People with weak eyesight cannot enlarge the text.', 'Allow pinch zoom.'],
  'nested-interactive': ['One control is placed inside another', 'Keyboard and screen reader users may not reach the inner one.', 'Separate the two controls.'],
  'scrollable-region-focusable': ['A scrolling box cannot be reached by keyboard', 'Keyboard users cannot read all of it.', 'Make the box focusable.'],
  'aria-hidden-focus': ['A hidden part can still be reached by keyboard', 'Screen reader users land on something that is not announced.', 'Take hidden controls out of the keyboard order.'],
  'aria-required-children': ['A menu or list is missing its parts', 'Screen readers may describe it wrongly.', 'Ask a developer to add the parts its role requires.'],
  'aria-required-parent': ['A menu or list item is outside its container', 'Screen readers may describe it wrongly.', 'Ask a developer to place it inside the right container.'],
  'aria-allowed-attr': ['A screen reader setting is used where it does not apply', 'Screen readers may describe the control wrongly.', 'Ask a developer to remove the setting.'],
  'aria-prohibited-attr': ['A screen reader setting is used where it is not allowed', 'Screen readers may ignore the name given.', 'Ask a developer to move the name to a suitable element.'],
  'aria-valid-attr-value': ['A screen reader setting has a wrong value', 'Screen readers may describe the control wrongly.', 'Ask a developer to correct the value.'],
  'link-in-text-block': ['Links are hard to tell from ordinary text', 'People who cannot see the colour difference miss them.', 'Underline links within text.', 'Web designer'],
  'target-size': ['Some buttons or links are too small to tap', 'People with limited movement may hit the wrong one.', 'Make them larger or space them apart.', 'Web designer'],
};

export function wordingFor(f: Finding): Wording {
  const rule = f.id === 'a11y/wcag-violation' ? /rule `([^`]+)`/i.exec(f.detail)?.[1] : undefined;
  const entry = (rule ? BY_RULE[rule] : undefined) ?? BY_ID[f.id.replace(/-(desktop|mobile)$/, '')];
  const base = BY_CATEGORY[f.category];
  // An image another site would not hand to the scanner is not known to be missing.
  if (f.severity === 'info' && /^layout\/broken-images/.test(f.id)) {
    return { ...base, title: 'Pictures from another site could not be checked', impact: 'Probably none: some sites turn away automated browsers, so visitors likely see them.', next: 'Open the page and look.', owner: 'Content editor' };
  }
  // A phone-only layout problem is named as one, which is what the reader needs to reproduce it.
  const phone = /^layout\/.*-mobile$/.test(f.id) ? ' on phones' : '';
  const [title, impact, next, owner] = entry ?? [f.title.replace(/^WCAG: /, '')];
  // Several old components each get their own line, so the line has to say which one it is.
  const named = f.id === 'dom/vulnerable-library' ? f.title : title;
  // Several cookies each get their own line too.
  const cookie = f.id === 'headers/cookie-flags' ? /^Cookie `([^`]+)` is missing/.exec(f.title)?.[1] : undefined;
  return { ...base, title: `${cookie ? `Cookie “${cookie}” is missing a safety setting` : named}${phone}`, impact, next, owner: owner ?? base.owner };
}
