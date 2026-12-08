// Refuses WebSocket and WebTransport connections that leave the scan's scope or hit a logout URL:
// their handshakes are not requests the DevTools `Fetch` domain pauses, and
// `Network.setBlockedURLs` does not stop them either. The scope guard evaluates this in every
// page, frame and worker it guards, before the app's own scripts run; `/*SCOPE*/null` is replaced
// with the scope. The checks mirror `Scope::allows` and `is_logout_url`. Constructing a refused
// socket throws a `SecurityError`, as the browser does for a blocked port.
//
// Best effort: a script that is out to defeat it could still find an unguarded constructor, for
// example in a document the guard has not reached yet.
(() => {
  const scope = /*SCOPE*/null;
  if (!scope || self.__gulpsuiteSocketGuard) return;
  Object.defineProperty(self, '__gulpsuiteSocketGuard', { value: true });

  const alphanumeric = (c) => c !== undefined && /[a-z0-9]/i.test(c);
  // A logout word that starts and ends a word: "/logout", "?a=sign-out", "/logOutNow". An
  // underscore reads as a hyphen: "/users/sign_out".
  const isLogout = (raw) => {
    const text = raw.replace(/_/g, '-');
    const lower = text.toLowerCase();
    return scope.logoutWords.some((word) => {
      for (let at = lower.indexOf(word); at !== -1; at = lower.indexOf(word, at + 1)) {
        const after = text[at + word.length];
        if (!alphanumeric(lower[at - 1]) && (!alphanumeric(after) || /[A-Z]/.test(after))) {
          return true;
        }
      }
      return false;
    });
  };
  const hostMatches = (host, pattern) =>
    pattern.startsWith('.') ? host === pattern.slice(1) || host.endsWith(pattern) : host === pattern;
  const allows = (raw) => {
    let url;
    try {
      url = new URL(String(raw), self.location.href);
    } catch (e) {
      return false;
    }
    if (!['ws:', 'wss:', 'http:', 'https:'].includes(url.protocol)) return false;
    const host = url.hostname.toLowerCase();
    const path = url.pathname || '/';
    if (
      scope.hosts.length > 0 &&
      !scope.hosts.some(
        (allowed) => host === allowed || (scope.includeSubdomains && host.endsWith('.' + allowed))
      )
    ) {
      return false;
    }
    if (scope.excludedHosts.some((denied) => hostMatches(host, denied))) return false;
    if (scope.excludedPathPrefixes.some((prefix) => path.startsWith(prefix))) return false;
    if (scope.pathPrefixes.length > 0 && !scope.pathPrefixes.some((prefix) => path.startsWith(prefix))) {
      return false;
    }
    return !isLogout(url.pathname + url.search);
  };

  const guard = (name) => {
    const Original = self[name];
    if (typeof Original !== 'function') return;
    const Guarded = function (url, ...rest) {
      if (!new.target) return Original.call(this, url, ...rest); // throws, as the original does
      if (!allows(url)) {
        throw new DOMException(`${name} to ${url} is outside the scan scope`, 'SecurityError');
      }
      return Reflect.construct(Original, [url, ...rest], new.target);
    };
    // The static constants, e.g. WebSocket.OPEN, are copied over. The original is not made the
    // guard's prototype: `Object.getPrototypeOf(WebSocket)` would hand it back unguarded.
    for (const key of Reflect.ownKeys(Original)) {
      if (key === 'prototype') continue;
      try {
        Object.defineProperty(Guarded, key, Object.getOwnPropertyDescriptor(Original, key));
      } catch (e) {} // one the guard cannot take must not leave the original unguarded
    }
    Object.setPrototypeOf(Guarded, Object.getPrototypeOf(Original));
    Guarded.prototype = Original.prototype;
    // `socket.constructor` must not hand back the unguarded original.
    Object.defineProperty(Original.prototype, 'constructor', { value: Guarded, writable: false, configurable: false });
    Object.defineProperty(self, name, { value: Guarded, writable: false, configurable: false });
  };
  for (const name of ['WebSocket', 'WebTransport']) {
    try {
      guard(name);
    } catch (e) {}
  }
})();
