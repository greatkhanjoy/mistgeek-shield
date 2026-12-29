/* global mistshDashboard */
(() => {
	'use strict';

	function wireConfirmForms() {
		document.querySelectorAll('.mistsh-dashboard form[data-confirm]').forEach((form) => {
			form.addEventListener('submit', (event) => {
				if (!window.confirm(form.dataset.confirm || 'Are you sure?')) {
					event.preventDefault();
					return;
				}
				const btn = form.querySelector('button[type="submit"]');
				if (btn) {
					btn.disabled = true;
				}
			});
		});
	}

	function wireAsyncScanner(cfg) {
		const form = document.getElementById(cfg.formId);
		if (!form) {
			return;
		}
		const run = form.querySelector('button[type="submit"]');
		const card = document.getElementById(cfg.cardId);
		const cancel = document.getElementById(cfg.cancelFormId);
		const stop = document.getElementById(cfg.cancelBtnId);
		const label = document.getElementById(cfg.labelId);
		const bar = document.getElementById(cfg.barId);
		const message = document.getElementById(cfg.msgId);
		if (!run || !card || !cancel || !stop || !label || !bar || !message) {
			return;
		}
		let timer;
		let advancing;
		let cancelling = false;

		function announce(text, error = false) {
			message.textContent = text;
			message.hidden = !text;
			message.classList.toggle('mistsh-notice-error', error);
		}

		async function request(operation) {
			const controller = new AbortController();
			const timeout = window.setTimeout(() => controller.abort(), 25000);
			try {
				const response = await fetch(mistshDashboard.url, {
					method: 'POST',
					mode: 'same-origin',
					credentials: 'same-origin',
					cache: 'no-store',
					signal: controller.signal,
					body: new URLSearchParams({
						action: cfg.ajaxAction,
						nonce: mistshDashboard.nonce,
						operation,
						run_id: form.dataset.runId || '',
					}),
				});
				if ([400, 401, 403].includes(response.status)) {
					throw new Error(mistshDashboard.expired);
				}
				if (response.status === 409) {
					const result = await response.json();
					throw new Error(result.data?.code === 'mistsh_stale_scan' ? mistshDashboard.stale : mistshDashboard.busy);
				}
				const result = await response.json();
				if (!response.ok || !result.success) {
					throw new Error(mistshDashboard.offline);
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
				plan(state.wait || 1);
				return;
			}
			form.dataset.status = state.status;
			card.hidden = true;
			run.disabled = false;
			if (state.status === 'complete') {
				announce(mistshDashboard.complete);
				window.location.assign(cfg.redirectUrl);
			} else if (state.status === 'cancelled') {
				announce(mistshDashboard.cancelled);
				run.focus();
			} else if (state.status === 'failed') {
				announce(mistshDashboard.failed, true);
			}
		}

		function showError(error) {
			const known = [mistshDashboard.expired, mistshDashboard.busy, mistshDashboard.offline, mistshDashboard.stale];
			announce(known.includes(error.message) ? error.message : mistshDashboard.offline, true);
			if (error.message === mistshDashboard.stale) {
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
			}, Math.max(250, Number(wait) * 1000));
		}

		form.addEventListener('submit', async (event) => {
			event.preventDefault();
			run.disabled = true;
			announce(cfg.startingText);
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
			plan(Number(form.dataset.wait || 1));
		}
	}

	wireConfirmForms();
	wireAsyncScanner({
		formId: 'mistsh-scan-form',
		cardId: 'mistsh-progress-card',
		cancelFormId: 'mistsh-cancel-form',
		cancelBtnId: 'mistsh-cancel',
		labelId: 'mistsh-stage-label',
		barId: 'mistsh-progress-bar',
		msgId: 'mistsh-scan-message',
		ajaxAction: 'mistsh_scan',
		redirectUrl: mistshDashboard.overview,
		startingText: mistshDashboard.starting,
	});
	wireAsyncScanner({
		formId: 'mistsh-malware-form',
		cardId: 'mistsh-malware-progress',
		cancelFormId: 'mistsh-malware-cancel-form',
		cancelBtnId: 'mistsh-malware-cancel',
		labelId: 'mistsh-malware-label',
		barId: 'mistsh-malware-bar',
		msgId: 'mistsh-malware-message',
		ajaxAction: 'mistsh_malware',
		redirectUrl: mistshDashboard.malwareUrl,
		startingText: mistshDashboard.startingMalware,
	});
})();
