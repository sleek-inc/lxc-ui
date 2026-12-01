// lxc-ui conveniences. Every page works without this file: it only adds
// click to copy, live filtering, live form hints and keyboard shortcuts.
(function () {
  "use strict";
  var doc = document;
  function all(sel, root) { return Array.prototype.slice.call((root || doc).querySelectorAll(sel)); }

  // Click to copy. The button's text is the exact value.
  function copy(text, el) {
    if (!navigator.clipboard) { return; }
    navigator.clipboard.writeText(text).then(function () {
      el.setAttribute("data-copied", "");
      setTimeout(function () { el.removeAttribute("data-copied"); }, 2000);
    }, function () {});
  }
  doc.addEventListener("click", function (e) {
    var c = e.target.closest(".lx-copy");
    if (c) { copy(c.textContent, c); return; }
    var b = e.target.closest("[data-copy-code]");
    if (b) {
      var code = b.parentNode.querySelector("code");
      if (code) { copy(code.textContent, b); }
    }
  });
  all("[data-copy-code]").forEach(function (b) { b.hidden = false; });

  // Danger zone: the button stays disabled until the name is typed. The
  // server checks the typed name as well.
  all("form[data-confirm]").forEach(function (f) {
    var input = f.querySelector("input[name=confirm]"), btn = f.querySelector("button");
    if (!input || !btn) { return; }
    function sync() { btn.disabled = input.value !== f.getAttribute("data-confirm"); }
    input.addEventListener("input", sync);
    sync();
  });

  // Launch form: show what will be left and the command, as you type.
  var launch = doc.querySelector("form[data-launch]");
  if (launch) {
    var name = launch.elements.name, image = launch.elements.image, memory = launch.elements.memory;
    var help = doc.getElementById("launch-help"), cmd = doc.getElementById("launch-cmd"), go = launch.querySelector("button[type=submit]");
    var project = launch.getAttribute("data-project");
    var freeMem = Number(launch.getAttribute("data-free-memory")), freeSlots = Number(launch.getAttribute("data-free-slots"));
    var taken = (launch.getAttribute("data-taken") || "").split(" ");
    var net = launch.querySelector("select[data-lan-network]"), staticBox = launch.querySelector("[data-lan-static]");
    var fmt = function (b) {
      if (b < 1073741824) { return Math.round(b / 1048576) + " MiB"; }
      var t = Math.round(b * 10 / 1073741824);
      return (t % 10 === 0 ? t / 10 : (t / 10).toFixed(1)) + " GiB";
    };
    var flag = function (b) { return b % 1073741824 === 0 ? b / 1073741824 + "GiB" : b / 1048576 + "MiB"; };
    var plural = function (n, w) { return n + " " + w + (n === 1 ? "" : "s"); };
    var update = function () {
      var n = name.value, m = Number(memory.value), ok = /^[a-z]([a-z0-9-]{0,29}[a-z0-9])?$/.test(n), err = "";
      if (!ok) { err = "Use lowercase letters, digits and hyphens, starting with a letter and not ending with a hyphen, 31 characters at most."; }
      else if (taken.indexOf(n) >= 0) { err = "An instance named " + n + " already exists in project " + project + "."; }
      else if (freeMem >= 0 && m > freeMem) { err = "Project " + project + " has " + fmt(freeMem) + " of memory left. Choose a smaller limit or delete an instance."; }
      var parts = [];
      if (freeMem >= 0) { parts.push(fmt(freeMem - m) + " of memory"); }
      if (freeSlots >= 0) { parts.push(plural(freeSlots - 1, "instance slot")); }
      help.textContent = err || (parts.length ? "After this launch, project " + project + " will have " + parts.join(" and ") + " left." : "");
      help.classList.toggle("lx-help--error", !!err);
      go.disabled = !!err;
      cmd.hidden = !ok;
      var mode = net ? net.value : "nat", img = image.value, extra = "";
      if (staticBox) { staticBox.hidden = mode !== "lan-static"; }
      if (mode === "lan-static") { img += "/cloud"; extra = " --network lxcui-lan -c cloud-init.network-config=\u2026"; }
      if (mode === "lan-dhcp") { extra = " --network lxcui-lan"; }
      if (ok) { cmd.querySelector("code").textContent = "incus launch images:" + img + " " + n + " --project " + project + " -c limits.memory=" + flag(m) + extra; }
    };
    launch.addEventListener("input", update);
    launch.addEventListener("change", update);
    update();
  }

  // Lists: filter as you type and keep ?q= in the address.
  var filter = doc.querySelector("input[data-filter]");
  var rows = function () { return all(".lx-table tbody tr").filter(function (r) { return !r.hidden; }); };
  if (filter) {
    filter.addEventListener("input", function () {
      var q = filter.value.trim().toLowerCase();
      all(".lx-table tbody tr").forEach(function (r) { r.hidden = r.textContent.toLowerCase().indexOf(q) < 0; });
      var u = new URL(location.href);
      if (q) { u.searchParams.set("q", q); } else { u.searchParams.delete("q"); }
      history.replaceState(null, "", u);
    });
  }

  // Keyboard: / filter, j k move, Enter open, g i / g v / g a go, c create.
  var current = -1, pendingG = 0;
  function mark(i) {
    var list = rows();
    if (!list.length) { return; }
    current = Math.max(0, Math.min(list.length - 1, i));
    list.forEach(function (r, k) { if (k === current) { r.setAttribute("data-current", ""); } else { r.removeAttribute("data-current"); } });
    var link = list[current].querySelector("a");
    if (link) { link.focus(); }
  }
  doc.addEventListener("keydown", function (e) {
    var t = e.target, typing = t.tagName === "INPUT" || t.tagName === "SELECT" || t.tagName === "TEXTAREA";
    if (e.ctrlKey || e.metaKey || e.altKey) { return; }
    if (typing) { if (e.key === "Escape") { t.blur(); } return; }
    var nav = doc.querySelector(".lx-nav");
    if (pendingG && Date.now() - pendingG < 1500 && nav) {
      var target = { i: "instances", v: "volumes", a: "activity" }[e.key];
      pendingG = 0;
      if (target) { var a = nav.querySelector("a[href$='/" + target + "']"); if (a) { location.href = a.href; } return; }
    }
    if (e.key === "g") { pendingG = Date.now(); }
    else if (e.key === "/" && filter) { e.preventDefault(); filter.focus(); }
    else if (e.key === "j") { mark(current + 1); }
    else if (e.key === "k") { mark(current - 1); }
    else if (e.key === "c") { var create = doc.querySelector("a[data-create]"); if (create) { location.href = create.href; } }
  });
})();
