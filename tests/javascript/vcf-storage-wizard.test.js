const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync('atlaso/app/static/app.js', 'utf8');
const start = source.indexOf('function initializeVcfStorageWizard(');
assert.notEqual(start, -1);
const initialize = source.slice(start, source.indexOf('\nfunction ', start + 1));

function createWizard({ selectedVolume, selectedPath, appliedVolume, appliedPath, selectedPolicy = '' }) {
  const fields = new Map([
    ['[data-atlaso-wizard-next]', {}],
    ['[data-vcf-storage-current]', { dataset: { volume: appliedVolume }, textContent: appliedPath }],
    ['[data-vcf-storage-migration]', {}],
    ['[data-vcf-storage-warning]', {}],
    ['[data-vcf-storage-unchanged]', {}],
    ['[data-vcf-storage-policy-review]', { textContent: '' }],
  ]);
  const next = fields.get('[data-atlaso-wizard-next]');
  const policies = ['move', 'leave', 'delete'].map((value) => ({
    value,
    checked: value === selectedPolicy,
  }));
  const policyGroup = { get value() { return policies.find((policy) => policy.checked)?.value || ''; } };
  let onVolumeChange;
  const volume = {
    value: selectedVolume,
    selectedOptions: [{ dataset: { storagePath: selectedPath } }],
    addEventListener(event, listener) {
      if (event === 'change') onVolumeChange = listener;
    },
  };
  const selectVolume = (value, path) => {
    volume.value = value;
    volume.selectedOptions = [{ dataset: { storagePath: path } }];
    onVolumeChange();
  };
  const selectPolicy = (value) => {
    policies.forEach((policy) => { policy.checked = policy.value === value; });
  };
  const form = {
    action: '/storage/settings',
    elements: { namedItem: (name) => name === 'storage_volume_uuid' ? volume : policyGroup },
    querySelector: (selector) => fields.get(selector),
    querySelectorAll: (selector) => selector === '[name=storage_migration_policy]' ? policies : [],
    reset() {
      volume.value = selectedVolume;
      volume.selectedOptions = [{ dataset: { storagePath: selectedPath } }];
      policies.forEach((policy) => { policy.checked = policy.value === selectedPolicy; });
    },
  };
  const dialog = { querySelector: () => form };
  const launcher = { addEventListener() {} };
  let wizard;
  const controller = { currentStepId: 'volume' };
  const requests = [];
  class FormDataStub {
    constructor() {
      this.values = new Map([['storage_volume_uuid', volume.value], ['storage_migration_policy', policyGroup.value]]);
    }
    set(name, value) { this.values.set(name, value); }
    get(name) { return this.values.get(name); }
  }
  const context = vm.createContext({
    document: { getElementById: () => dialog, querySelector: () => launcher },
    window: {
      AtlasoUiPatterns: { createWizard: (config) => { wizard = config; return controller; } },
      location: { reload() {} },
    },
    FormData: FormDataStub,
    fetch: async (_url, options) => {
      requests.push(options.body);
      return { ok: true, json: async () => ({ status: 'saved' }) };
    },
  });
  vm.runInContext(`${initialize}\ninitializeVcfStorageWizard();`, context);
  wizard.onOpen();
  wizard.onStepChange({ step: { id: 'volume' } });
  return { fields, next, wizard, controller, requests, selectVolume, selectPolicy };
}

test('pending storage can advance to revise its saved migration policy', async () => {
  const state = createWizard({
    selectedVolume: 'pending-volume',
    selectedPath: '/mnt/pending-volume/service',
    appliedVolume: '',
    appliedPath: '/mnt/appliance-default',
    selectedPolicy: 'leave',
  });

  assert.equal(state.next.disabled, false);
  assert.equal(state.wizard.validateStep({ step: { id: 'volume' } }).valid, true);
  state.controller.currentStepId = 'data';
  state.wizard.onStepChange({ step: { id: 'data' } });
  assert.match(state.wizard.validateStep({ step: { id: 'data' } }).message, /Choose a different action/);
  assert.equal(state.wizard.prepareReview().valid, false);

  state.selectPolicy('delete');
  assert.equal(state.wizard.validateStep({ step: { id: 'data' } }).valid, true);
  assert.equal(state.wizard.prepareReview().valid, true);
  assert.equal(state.fields.get('[data-vcf-storage-policy-review]').textContent, 'Permanently delete after switching');
  await state.wizard.onSubmit();
  assert.equal(state.requests.length, 1);
  assert.equal(state.requests[0].get('storage_volume_uuid'), 'pending-volume');
  assert.equal(state.requests[0].get('storage_migration_policy'), 'delete');
});

test('an unlocked review still requires a policy after changing the destination', async () => {
  const state = createWizard({
    selectedVolume: 'pending-volume',
    selectedPath: '/mnt/pending-volume/service',
    appliedVolume: '',
    appliedPath: '/mnt/appliance-default',
    selectedPolicy: 'move',
  });
  state.selectPolicy('leave');
  assert.equal(state.wizard.prepareReview().valid, true);

  state.selectVolume('another-volume', '/mnt/another-volume/service');
  assert.equal(state.wizard.validateStep({ step: { id: 'volume' } }).valid, true);
  assert.equal(state.wizard.prepareReview().step, 'data');
  assert.equal((await state.wizard.onSubmit()).valid, false);
  assert.equal(state.requests.length, 0);
});

test('unchanged applied storage remains a no-op and rejects a stale review', async () => {
  const state = createWizard({
    selectedVolume: '',
    selectedPath: '/mnt/appliance-default',
    appliedVolume: '',
    appliedPath: '/mnt/appliance-default',
  });

  assert.equal(state.next.disabled, true);
  assert.equal(state.wizard.validateStep({ step: { id: 'volume' } }).valid, false);
  state.controller.currentStepId = 'review';
  assert.equal(state.wizard.validateStep({ step: { id: 'review' } }).valid, false);
  assert.equal(state.wizard.prepareReview().valid, false);
  assert.equal((await state.wizard.onSubmit()).valid, false);
  assert.equal(state.requests.length, 0);
});

test('returning to the applied volume cancels a pending assignment', async () => {
  const state = createWizard({
    selectedVolume: 'pending-volume',
    selectedPath: '/mnt/pending-volume/service',
    appliedVolume: '',
    appliedPath: '/mnt/appliance-default',
    selectedPolicy: 'move',
  });

  state.selectVolume('', '/mnt/appliance-default');
  assert.equal(state.wizard.validateStep({ step: { id: 'volume' } }).valid, true);
  state.controller.currentStepId = 'data';
  state.wizard.onStepChange({ step: { id: 'data' } });
  assert.equal(state.next.disabled, false);
  assert.equal(state.wizard.validateStep({ step: { id: 'data' } }).valid, true);
  assert.equal(state.wizard.prepareReview().valid, true);
  assert.equal(state.fields.get('[data-vcf-storage-policy-review]').textContent, 'No change');
  state.controller.currentStepId = 'review';
  state.wizard.onStepChange({ step: { id: 'review' } });
  await state.wizard.onSubmit();
  assert.equal(state.requests[0].get('storage_migration_policy'), 'leave');
});

test('an unavailable proposed path cannot be reviewed or submitted', async () => {
  const state = createWizard({
    selectedVolume: '',
    selectedPath: '/mnt/appliance-default',
    appliedVolume: '',
    appliedPath: '/mnt/appliance-default',
  });

  state.selectVolume('unavailable', '');
  assert.equal(state.next.disabled, true);
  assert.equal(state.wizard.validateStep({ step: { id: 'volume' } }).valid, false);
  assert.equal(state.wizard.prepareReview().valid, false);
  assert.equal((await state.wizard.onSubmit()).valid, false);
  assert.equal(state.requests.length, 0);
});
