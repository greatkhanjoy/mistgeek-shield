/* global mgsDashboard */
(() => {
	'use strict';

	const form = document.getElementById('mgs-scan-form');
	if (!form) {
		return;
	}

	const run = form.querySelector('button');
	const card = document.getElementById('mgs-progress-card');
	const cancel = document.getElementById('mgs-cancel-form');
	const stop = document.getElementById('mgs-cancel');
	const label = document.getElementById('mgs-stage-label');
	const bar = document.getElementById('mgs-progress-bar');
	const message = document.getElementById('mgs-scan-message');
	let timer;
	let advancing;
	let cancelling = false;

	function announce(text, error = false) {
		message.textContent = text;
		message.hidden = !text;
		message.classList.toggle('mgs-notice-error', error);
	}

	async function request(operation) {
		const controller = new AbortController();
		const timeout = window.setTimeout(() => controller.abort(), 20000);
		try {
			const response = await fetch(mgsDashboard.url, {
				method: 'POST',
				mode: 'same-origin',
				credentials: 'same-origin',
				cache: 'no-store',
				signal: controller.signal,
				body: new URLSearchParams({ action: 'mgs_scan', nonce: mgsDashboard.nonce, operation, run_id: form.dataset.runId }),
			});
			if ([400, 401, 403].includes(response.status)) {
				throw new Error(mgsDashboard.expired);
			}
			if (response.status === 409) {
				const result = await response.json();
				throw new Error(result.data?.code === 'stale_scan' ? mgsDashboard.stale : mgsDashboard.busy);
			}
			const result = await response.json();
			if (!response.ok || !result.success) {
				throw new Error(mgsDashboard.offline);
			}
			return result.data;
		} finally {
			window.clearTimeout(timeout);
		}
	}

	function show(state) {
		form.dataset.runId = state.id;
		cancel.elements.run_id.value = state.id;
		if (label.textContent !== state.label) {
			label.textContent = state.label;
		}
		bar.value = state.progress;
		if (state.status === 'running') {
			card.hidden = false;
			run.disabled = true;
			form.dataset.status = 'running';
			plan(state.wait);
			return;
		}
		form.dataset.status = state.status;
		card.hidden = true;
		run.disabled = false;
		if (state.status === 'complete') {
			announce(mgsDashboard.complete);
			window.location.assign(mgsDashboard.overview);
		} else if (state.status === 'cancelled') {
			announce(mgsDashboard.cancelled);
			run.focus();
		} else if (state.status === 'failed') {
			announce(mgsDashboard.failed, true);
		}
	}

	function showError(error) {
		const known = [mgsDashboard.expired, mgsDashboard.busy, mgsDashboard.offline, mgsDashboard.stale];
		announce(known.includes(error.message) ? error.message : mgsDashboard.offline, true);
		if (error.message === mgsDashboard.stale) {
			card.hidden = true;
			form.dataset.status = 'idle';
		}
		run.disabled = false;
	}

	function plan(wait) {
		window.clearTimeout(timer);
		timer = window.setTimeout(() => {
			advancing = request('advance').then((state) => {
				if (!cancelling) {
					show(state);
				}
			}).catch(showError).finally(() => {
				advancing = undefined;
			});
		}, Math.max(250, wait * 1000));
	}

	form.addEventListener('submit', async (event) => {
		event.preventDefault();
		run.disabled = true;
		announce(mgsDashboard.starting);
		try {
			const state = await request('start');
			announce('');
			show(state);
		} catch (error) {
			showError(error);
		}
	});

	cancel.addEventListener('submit', async (event) => {
		event.preventDefault();
		cancelling = true;
		stop.disabled = true;
		window.clearTimeout(timer);
		try {
			await advancing;
			show(await request('cancel'));
		} catch (error) {
			showError(error);
			if (form.dataset.status === 'running') {
				plan(2);
			}
		} finally {
			stop.disabled = false;
			cancelling = false;
		}
	});

	if (form.dataset.status === 'running') {
		plan(Number(form.dataset.wait));
	}
})();
