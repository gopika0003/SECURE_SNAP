document.addEventListener('DOMContentLoaded', function () {
  setTimeout(function () {
    document.querySelectorAll('.alert').forEach(function (alert) {
      var bsAlert = new bootstrap.Alert(alert);
      bsAlert.close();
    });
  }, 4000);

  // Checkout: show only the fields for the selected payment method.
  // Panels start visible in the HTML so that if this script fails to run,
  // every method's fields stay reachable instead of being stuck hidden.
  var methods = document.querySelectorAll('input[name="payment_method"]');
  if (methods.length) {
    var showPanel = function (method) {
      document.querySelectorAll('.pay-panel').forEach(function (panel) {
        panel.classList.toggle('d-none', panel.dataset.method !== method);
      });
    };
    methods.forEach(function (radio) {
      radio.addEventListener('change', function () {
        showPanel(radio.value);
      });
    });
    var checked = document.querySelector('input[name="payment_method"]:checked');
    showPanel(checked ? checked.value : null);
  }
});
