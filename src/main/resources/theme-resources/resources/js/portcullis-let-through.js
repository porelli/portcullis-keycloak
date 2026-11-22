// portcullis-let-through.ftl (contract §8.1 "Let through"): posts the page's
// empty form once, after the gate's rise (560 ms) and a short pause; at once
// with prefers-reduced-motion: reduce. The form's action is Keycloak's own
// login-action URL: the post completes the required action and Keycloak
// continues as it would have without the page. Without scripts the page's
// <noscript> Continue button does the same.
(function () {
  "use strict";
  var form = document.getElementById("portcullis-let-through-form");
  if (!form) {
    return;
  }
  var reduce = !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  var sent = false;
  function go() {
    if (sent) {
      return;
    }
    sent = true;
    form.submit();
  }
  window.setTimeout(go, reduce ? 0 : 1060);
})();
