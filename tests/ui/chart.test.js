const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

test('chart stays empty until data loads and clears after failure', () => {
    const source = fs.readFileSync('app/static/dashboard.js', 'utf8');
    const chart = source.slice(source.indexOf('// Buckets cover'), source.indexOf('elements.uploadForm.addEventListener'));
    const nodes = new Map();
    function node(selector) {
        if (!nodes.has(selector)) nodes.set(selector, {textContent: '', attrs: {}, dataset: {}, setAttribute(k, v) { this.attrs[k] = v; }, addEventListener() {}});
        return nodes.get(selector);
    }
    const buttons = ['1h', '6h', '24h', '7d'].map((range) => ({...node(range), dataset: {range}}));
    const context = {document: {querySelector: node, querySelectorAll: () => buttons}, Date};
    vm.runInNewContext(chart + '\nthis.run = { drawChart, setChartState, load: () => { chartEvents = []; setChartState("ready"); drawChart(); } };', context);
    context.run.drawChart();
    assert.equal(node('#chart-line').attrs.d || '', '');
    context.run.load();
    assert.ok(node('#chart-line').attrs.d);
    assert.ok(node('#chart-end').textContent);
    context.run.setChartState('unavailable');
    assert.equal(node('#chart-line').attrs.d, '');
    assert.match(node('#chart-readout').textContent, /unavailable/i);
    assert.ok(buttons.every((button) => button.disabled));
});
