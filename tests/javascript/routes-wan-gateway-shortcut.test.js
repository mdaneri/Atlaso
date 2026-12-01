const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

const source = fs.readFileSync("atlaso/app/static/app.js", "utf8");

function functionSource(name) {
  const start = source.indexOf(`function ${name}(`);
  const asyncStart = source.indexOf(`async function ${name}(`);
  const index = start === -1 ? asyncStart : asyncStart === -1 ? start : Math.min(start, asyncStart);
  assert.notEqual(index, -1, `missing function ${name}`);
  const next = source.indexOf("\nfunction ", index + 1);
  const nextAsync = source.indexOf("\nasync function ", index + 1);
  const candidates = [next, nextAsync].filter((candidate) => candidate !== -1);
  return source.slice(index, candidates.length ? Math.min(...candidates) : source.length);
}

function createHarness(extra = {}) {
  const calls = [];
  const wizard = functionSource("initializeRoutesWanWizards");
  const submit = wizard.slice(wizard.indexOf("      onSubmit: async"), wizard.indexOf("      closeOnSubmit: false,"));
  const context = vm.createContext({
    rememberRoutesWanTab: (tab) => calls.push(["remember", tab]),
    managementUiPath: (path) => path,
    kind: "routing",
    config: { noun: "routing permission", tab: "routes-wan-routing-panel" },
    form: { action: "/routes-wan/routing-rules" },
    wizardGatewayShortcut: true,
    FormData: class {},
    fetch: async () => ({ ok: true }),
    routesWanResponseMessage: (message) => message,
    routesWanWizardErrorTarget: () => ({}),
    window: {
      history: { replaceState: (...args) => calls.push(["history", ...args]) },
      location: { reload: () => calls.push(["reload"]) },
    },
    ...extra,
  });
  vm.runInContext([
    functionSource("routesWanAddressFamily"),
    functionSource("isValidIpv4Address"),
    functionSource("isValidCidr"),
    functionSource("ipv4GatewayIsOnLink"),
    functionSource("ipv4AddressToInteger"),
    functionSource("integerToIpv4Address"),
    functionSource("routesWanIpv4Network"),
    functionSource("routesWanGatewayShortcutTarget"),
    functionSource("routesWanExistingGatewayPermission"),
    functionSource("routesWanGatewayPermissionPrefill"),
    functionSource("routesWanWizardSaveLocation"),
    functionSource("initializeRoutesWanRoutesTable"),
    "globalThis.helpers = { routesWanGatewayShortcutTarget, routesWanExistingGatewayPermission, routesWanGatewayPermissionPrefill };",
    `globalThis.submit = ({${submit}}).onSubmit;`,
  ].join("\n"), context);
  return { helpers: context.helpers, initializeRoutes: context.initializeRoutesWanRoutesTable, submit: context.submit, calls };
}

const route = {
  id: 7,
  enabled: true,
  destination_cidr: "0.0.0.0/0",
  gateway: "192.168.1.1",
  interface_name: "eth0",
};
const targets = [{ name: "eth0", role: "access", ip_cidr: "192.168.1.254/24" }];

test("gateway shortcut requires an enabled canonical IPv4 default route with an on-link IPv4 target", () => {
  const { helpers } = createHarness();
  assert.deepEqual({ ...helpers.routesWanGatewayShortcutTarget(route, targets) }, {
    ...targets[0], source_cidr: "192.168.1.0/24",
  });
  assert.equal(helpers.routesWanGatewayShortcutTarget({ ...route, enabled: false }, targets), null);
  assert.equal(helpers.routesWanGatewayShortcutTarget({ ...route, destination_cidr: "0.0.0.0/00" }, targets), null);
  assert.equal(helpers.routesWanGatewayShortcutTarget({ ...route, destination_cidr: "::/0" }, targets), null);
  assert.equal(helpers.routesWanGatewayShortcutTarget({ ...route, gateway: "192.168.2.1" }, targets), null);
  assert.equal(helpers.routesWanGatewayShortcutTarget(route, [{ ...targets[0], role: "management" }]), null);
  assert.equal(helpers.routesWanGatewayShortcutTarget(route, [{ name: "eth0", role: "access" }]), null);
  assert.equal(helpers.routesWanGatewayShortcutTarget(route, [{ ...targets[0], ip_cidr: " " }]), null);
});

test("gateway shortcut prefill is same-interface, IPv4 allow and shows the canonical source network", () => {
  const { helpers } = createHarness();
  const target = helpers.routesWanGatewayShortcutTarget(route, targets);
  assert.deepEqual({ ...helpers.routesWanGatewayPermissionPrefill(target) }, {
    name: "IPv4 gateway via eth0",
    description: "Allow IPv4 clients from 192.168.1.0/24 to reach routed destinations through eth0.",
    source_interface: "eth0",
    destination_interface: "eth0",
    policy: "allow",
    ip_family: 4,
    priority: 100,
    enabled: true,
    gateway_shortcut: true,
  });
});

test("IPv4 and dual-family existing rules, including disabled denies, are reused without overwrite", () => {
  const { helpers } = createHarness();
  for (const ipFamily of [4, 0, "4", "0"]) {
    const existing = { id: 3, source_interface: "eth0", destination_interface: "eth0", ip_family: ipFamily, policy: "allow", enabled: false };
    assert.equal(helpers.routesWanExistingGatewayPermission("eth0", [existing]), existing);
  }
  const deny = { id: 4, source_interface: "eth0", destination_interface: "eth0", ip_family: 0, policy: "deny", enabled: false };
  const allow = { id: 5, source_interface: "eth0", destination_interface: "eth0", ip_family: 4, policy: "allow", enabled: true };
  assert.equal(helpers.routesWanExistingGatewayPermission("eth0", [allow, deny]), deny);
  assert.equal(helpers.routesWanExistingGatewayPermission("eth0", [{ ...deny, ip_family: 6 }]), null);
  assert.equal(helpers.routesWanExistingGatewayPermission("eth0", [{ ...deny, destination_interface: "eth1" }]), null);
});

test("the route row action reads the current permission and target projection after inline edits", () => {
  class Element {
    constructor(dataset) {
      this.dataset = dataset;
    }
  }
  const originalRule = { id: 9, source_interface: "eth0", destination_interface: "eth0", ip_family: 4, enabled: true };
  const routeTable = new Element({ canWrite: "true", routes: JSON.stringify([route]), targetOptions: JSON.stringify(targets) });
  const routingTable = new Element({ targetOptions: JSON.stringify(targets), rules: JSON.stringify([originalRule]) });
  const tables = { "routes-wan-routes-table": routeTable, "routes-wan-routing-table": routingTable };
  const launches = [];
  let gatewayAction;
  const { initializeRoutes } = createHarness({
    HTMLElement: Element,
    Tabulator: class {},
    document: { getElementById: (id) => tables[id] },
    wanPolicyValues: () => ({}),
    openRoutesWanWizard: (...args) => launches.push(args),
    window: {
      AtlasoUiPatterns: {
        createGrid({ options }) {
          gatewayAction = options.rowContextMenu.find((item) => item.label === "Allow clients through this gateway");
          return {};
        },
      },
    },
  });
  initializeRoutes();
  const row = { getData: () => route, getElement: () => routeTable };
  assert.equal(gatewayAction.disabled(row), false);

  routingTable.dataset.rules = JSON.stringify([{ ...originalRule, enabled: false }]);
  gatewayAction.action(null, row);
  const [[kind, openedRule, launcher]] = launches;
  assert.equal(kind, "routing");
  assert.equal(launcher, routeTable);
  assert.deepEqual({ ...openedRule }, { ...originalRule, enabled: false });

  routingTable.dataset.targetOptions = "[]";
  assert.equal(gatewayAction.disabled(row), true);
  gatewayAction.action(null, row);
  assert.equal(launches.length, 1);
});

test("only successful shortcut saves reload into global Apply; ordinary and failed saves retain their flows", async () => {
  const failed = createHarness({ fetch: async () => ({ ok: false, text: async () => "Name already in use" }) });
  assert.deepEqual({ ...await failed.submit() }, { ok: false, message: "Name already in use" });
  assert.deepEqual(failed.calls, []);

  const shortcut = createHarness();
  assert.deepEqual({ ...await shortcut.submit() }, { valid: true, close: false });
  assert.deepEqual(shortcut.calls, [
    ["remember", "routes-wan-routing-panel"],
    ["history", null, "", "/dashboard#appliance-apply-review"],
    ["reload"],
  ]);

  const ordinary = createHarness({ wizardGatewayShortcut: false });
  assert.deepEqual({ ...await ordinary.submit() }, { valid: true, close: false });
  assert.deepEqual(ordinary.calls, [
    ["remember", "routes-wan-routing-panel"],
    ["history", null, "", "/routes-wan#routes-wan-routing-panel"],
    ["reload"],
  ]);
});
