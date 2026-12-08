// Reads what the rendered page offers the crawler. Evaluated with `Runtime.evaluate`
// (`returnByValue`), it returns:
//   { url, links: [absolute http(s) URL], clickables: [{ selector, label, attrs, x, y }],
//     forms: [{ selector, action, fields: [[name, type]] }] }
// `attrs` joins the text, id, name, class, href, aria-label and title of a control so the Rust
// side can apply its never-click rule. Form properties are read through the prototype because
// a field named `action` or `elements` shadows the form's own property.
(() => {
  // A selector that names exactly this element: `tag:nth-of-type(n)` at every step from <html>.
  const pathOf = (element) => {
    const steps = [];
    for (let node = element; node && node.nodeType === 1; node = node.parentElement) {
      let index = 1;
      for (let sibling = node.previousElementSibling; sibling; sibling = sibling.previousElementSibling) {
        if (sibling.localName === node.localName) index++;
      }
      steps.unshift(`${CSS.escape(node.localName)}:nth-of-type(${index})`);
    }
    return steps.join(' > ');
  };
  const clean = (text) => (text || '').replace(/\s+/g, ' ').trim();
  const attribute = (element, name) => Element.prototype.getAttribute.call(element, name) || '';
  const isVisible = (element) =>
    element.getClientRects().length > 0 && getComputedStyle(element).visibility !== 'hidden';

  const links = [];
  for (const anchor of document.querySelectorAll('a[href], area[href]')) {
    const href = anchor.href;
    if (/^https?:/i.test(href) && !links.includes(href)) links.push(href);
  }

  const startX = window.scrollX;
  const startY = window.scrollY;
  const clickables = [];
  const candidates = document.querySelectorAll(
    'button, input[type=button], input[type=submit], input[type=image], summary, [onclick], ' +
      '[role=button], [role=link], [role=tab], [role=menuitem], ' +
      'a[href^="javascript:" i], a:not([href])'
  );
  for (const element of candidates) {
    if (element.disabled || !isVisible(element)) continue;
    // A form's own submit control belongs to the form, which is filled before it is submitted.
    const type = (element.type || '').toLowerCase();
    if (element.form && (type === 'submit' || type === 'image')) continue;
    const text = clean(element.innerText || element.value);
    const label = clean(attribute(element, 'aria-label')) || text || clean(attribute(element, 'title'));
    const attrs = [text, ...['id', 'name', 'class', 'href', 'aria-label', 'title'].map((name) => attribute(element, name))]
      .join(' ');
    element.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
    const box = element.getBoundingClientRect();
    clickables.push({
      selector: pathOf(element),
      label: label.slice(0, 80),
      attrs,
      x: box.left + box.width / 2,
      y: box.top + box.height / 2,
    });
  }
  window.scrollTo({ left: startX, top: startY, behavior: 'instant' });

  const elementsOf = Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'elements').get;
  const notFields = new Set(['submit', 'button', 'reset', 'image', 'fieldset', 'output', 'object']);
  const forms = Array.from(document.querySelectorAll('form'), (form) => ({
    selector: pathOf(form),
    action: new URL(attribute(form, 'action'), document.baseURI).href,
    fields: Array.from(elementsOf.call(form))
      .filter((field) => field.name && !notFields.has(field.type))
      .map((field) => [field.name, field.type]),
  }));

  return { url: location.href, links, clickables, forms };
})()
