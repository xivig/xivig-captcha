/**
 * Xivig Aegis Browser Client SDK v2.0.0
 * Privacy-first, WebWorker-accelerated, CSP-compliant anti-abuse engine.
 */
(function (root, factory) {
    if (typeof define === 'function' && define.amd) define([], factory);
    else if (typeof module === 'object' && module.exports) module.exports = factory();
    else root.Aegis = factory();
}(typeof self !== 'undefined' ? self : this, function () {
    'use strict';

    class AegisClient {
        constructor(options = {}) {
            this.options = Object.assign({
                endpoint: '/aegis/challenge',
                workerUrl: '/vendor/aegis/js/aegis-worker.js',
                containerId: 'aegis-container',
                inputName: 'aegis_payload',
                timeoutMs: 30000,
                maxIterations: 5000000,
                onSuccess: null,
                onError: null
            }, options);

            this.options.maxIterations = Math.max(1000, Math.min(5000000, Number(this.options.maxIterations) || 5000000));
            this.options.timeoutMs = Math.max(3000, Math.min(60000, Number(this.options.timeoutMs) || 30000));
            this.startedAt = Date.now();
            this.resolvedPayload = null;
            this.activeChallengeMode = null;
            this.isSolving = false;
            this.pendingSubmit = false;
            this.form = null;
            this.submitHandler = null;

            if (document.readyState === 'loading') {
                document.addEventListener('DOMContentLoaded', () => this.init(), { once: true });
            } else {
                this.init();
            }
        }

        init() {
            const container = document.getElementById(this.options.containerId);
            if (!container) return;

            this.options.endpoint = container.dataset.endpoint || this.options.endpoint;
            this.options.inputName = container.dataset.input || this.options.inputName;
            if (container.dataset.worker) this.options.workerUrl = container.dataset.worker;

            this.form = container.closest('form');
            if (this.form) {
                this.submitHandler = (event) => {
                    if (!this.resolvedPayload) {
                        event.preventDefault();
                        if (this.activeChallengeMode === 'image') {
                            const input = container.querySelector('.aegis-image-input');
                            const hint = container.querySelector('.aegis-image-hint');
                            if (hint) {
                                hint.textContent = 'Please enter the characters shown above.';
                                hint.classList.add('aegis-image-hint-error');
                            }
                            if (input) input.focus();
                            return;
                        }
                        if (this.activeChallengeMode === 'interactive') {
                            const handle = container.querySelector('.aegis-slider-handle');
                            const hint = container.querySelector('.aegis-interactive-hint');
                            if (hint) {
                                hint.textContent = 'Please slide the puzzle piece into place.';
                                hint.classList.add('aegis-image-hint-error');
                            }
                            if (handle) handle.focus();
                            return;
                        }
                        this.pendingSubmit = true;
                        if (!this.isSolving) this.startChallengeFlow();
                    }
                };
                this.form.addEventListener('submit', this.submitHandler);
            }

            this.renderStatus('loading', 'Checking security…');
            this.startChallengeFlow();
        }

        async startChallengeFlow() {
            if (this.isSolving || this.resolvedPayload) return;
            this.isSolving = true;

            const controller = new AbortController();
            const timer = setTimeout(() => controller.abort(), this.options.timeoutMs);

            try {
                const response = await fetch(this.options.endpoint, {
                    method: 'GET',
                    headers: { 'Accept': 'application/json' },
                    credentials: 'same-origin',
                    cache: 'no-store',
                    signal: controller.signal
                });

                if (!response.ok) {
                    throw new Error(`Challenge request failed (${response.status}).`);
                }

                const challenge = await response.json();
                if (!challenge || typeof challenge.token !== 'string' ||
                    typeof challenge.seed !== 'string' || !/^[a-f0-9]{64}$/.test(challenge.seed) ||
                    !Number.isInteger(challenge.difficulty) || challenge.difficulty < 1 || challenge.difficulty > 5) {
                    throw new Error('Server returned an invalid challenge.');
                }

                // Check if server mandates a visual image CAPTCHA or interactive step-up challenge
                if (challenge.mode === 'image' || challenge.challenge_type === 'image') {
                    if (typeof challenge.image !== 'string' || typeof challenge.image_token !== 'string' ||
                        (!challenge.image.startsWith('data:image/png;base64,') && !challenge.image.startsWith('data:image/svg+xml;base64,'))) {
                        throw new Error('Server returned an invalid image challenge.');
                    }
                    this.renderImageCaptcha(challenge);
                    return;
                }

                if (challenge.step_up || challenge.mode === 'interactive') {
                    this.renderInteractiveStepUp(challenge);
                    return;
                }

                const powNonce = await this.solveProofOfWork(challenge.seed, challenge.difficulty, controller.signal);

                const payload = {
                    token: challenge.token,
                    powNonce: powNonce,
                    telemetry: {
                        webdriver: navigator.webdriver === true,
                        durationMs: Math.max(0, Date.now() - this.startedAt)
                    }
                };

                this.resolvedPayload = btoa(JSON.stringify(payload));
                this.injectHiddenField(this.resolvedPayload);
                this.renderStatus('success', 'Security check complete');

                if (typeof this.options.onSuccess === 'function') {
                    this.options.onSuccess(this.resolvedPayload);
                }

                if (this.pendingSubmit && this.form) {
                    this.pendingSubmit = false;
                    this.form.requestSubmit();
                }

            } catch (error) {
                const message = error && error.name === 'AbortError'
                    ? 'Security check timed out. Please try again.'
                    : 'Security check could not be completed. Please retry.';
                this.renderStatus('error', message);
                if (typeof this.options.onError === 'function') {
                    this.options.onError(error);
                }
            } finally {
                clearTimeout(timer);
                this.isSolving = false;
            }
        }

        async solveProofOfWork(seed, difficulty, signal) {
            const targetPrefix = '0'.repeat(difficulty);

            // 1. Try CSP-Compliant External Static Worker First
            if (typeof Worker !== 'undefined' && this.options.workerUrl) {
                try {
                    const worker = new Worker(this.options.workerUrl);
                    return await this.runWorkerPromise(worker, seed, targetPrefix, signal);
                } catch (e) {
                    // Fall back to Blob worker or main thread
                }
            }

            // 2. Try Blob Worker (If CSP allows blob:)
            if (typeof Worker !== 'undefined' && typeof Blob !== 'undefined' && URL.createObjectURL) {
                let worker, objectUrl;
                try {
                    const workerSource = `self.onmessage=async(e)=>{const{seed,targetPrefix,maxIterations}=e.data;const enc=new TextEncoder();const half=Math.ceil(targetPrefix.length/2);for(let n=0;n<maxIterations;n++){if(n%2048===0&&self.cancelled)return;const b=await crypto.subtle.digest('SHA-256',enc.encode(seed+':'+n));const a=new Uint8Array(b);let h='';for(let i=0;i<half;i++)h+=a[i].toString(16).padStart(2,'0');if(h.startsWith(targetPrefix)){postMessage({success:true,nonce:String(n)});return;}}postMessage({success:false,error:'exhausted'});};`;
                    objectUrl = URL.createObjectURL(new Blob([workerSource], { type: 'text/javascript' }));
                    worker = new Worker(objectUrl);
                    const result = await this.runWorkerPromise(worker, seed, targetPrefix, signal);
                    URL.revokeObjectURL(objectUrl);
                    return result;
                } catch (error) {
                    if (worker) worker.terminate();
                    if (objectUrl) URL.revokeObjectURL(objectUrl);
                    if (signal.aborted) throw error;
                }
            }

            // 3. Main-Thread Yielding Fallback
            const enc = new TextEncoder();
            const halfLen = Math.ceil(targetPrefix.length / 2);
            for (let nonce = 0; nonce < this.options.maxIterations; nonce++) {
                if (signal.aborted) throw new DOMException('Aborted', 'AbortError');
                const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(`${seed}:${nonce}`)));
                let hex = '';
                for (let i = 0; i < halfLen; i++) hex += digest[i].toString(16).padStart(2, '0');
                if (hex.startsWith(targetPrefix)) return String(nonce);
                if (nonce % 512 === 0) await new Promise(resolve => setTimeout(resolve, 0));
            }

            throw new Error('Proof-of-work iteration limit reached.');
        }

        runWorkerPromise(worker, seed, targetPrefix, signal) {
            return new Promise((resolve, reject) => {
                const cleanup = () => {
                    worker.terminate();
                    signal.removeEventListener('abort', abortHandler);
                };
                const abortHandler = () => {
                    cleanup();
                    reject(new DOMException('Aborted', 'AbortError'));
                };

                signal.addEventListener('abort', abortHandler, { once: true });

                worker.onmessage = (event) => {
                    cleanup();
                    if (event.data && (event.data.nonce !== undefined || event.data.success)) {
                        resolve(event.data.nonce);
                    } else {
                        reject(new Error(event.data?.error || 'Worker iteration limit reached.'));
                    }
                };

                worker.onerror = () => {
                    cleanup();
                    reject(new Error('Worker execution error.'));
                };

                worker.postMessage({ seed, targetPrefix, maxIterations: this.options.maxIterations });
            });
        }

        renderImageCaptcha(challenge) {
            const container = document.getElementById(this.options.containerId);
            if (!container) return;

            this.activeChallengeMode = 'image';
            this.resolvedPayload = null;
            this.injectHiddenField('');
            container.replaceChildren();

            const box = document.createElement('div');
            box.className = 'aegis-image-box';
            box.setAttribute('role', 'region');
            box.setAttribute('aria-label', 'Image security verification');

            const header = document.createElement('div');
            header.className = 'aegis-image-header';

            const title = document.createElement('span');
            title.className = 'aegis-image-title';
            title.textContent = 'Enter the characters shown';
            header.appendChild(title);

            const refreshBtn = document.createElement('button');
            refreshBtn.type = 'button';
            refreshBtn.className = 'aegis-image-refresh';
            refreshBtn.setAttribute('aria-label', 'Refresh security image');
            refreshBtn.textContent = '↻ Refresh';
            header.appendChild(refreshBtn);

            const frame = document.createElement('div');
            frame.className = 'aegis-image-frame';

            const img = document.createElement('img');
            img.className = 'aegis-image-preview';
            img.src = challenge.image;
            img.alt = 'Security verification characters';
            img.width = Number(challenge.width) || 220;
            img.height = Number(challenge.height) || 70;
            img.draggable = false;
            frame.appendChild(img);

            const inputRow = document.createElement('div');
            inputRow.className = 'aegis-image-input-row';

            const expectedLength = Number(challenge.length) || 5;
            const input = document.createElement('input');
            input.type = 'text';
            input.className = 'aegis-image-input';
            input.autocomplete = 'off';
            input.autocapitalize = 'characters';
            input.spellcheck = false;
            input.maxLength = Math.max(4, Math.min(12, expectedLength + 2));
            input.placeholder = 'Enter code';
            input.setAttribute('aria-label', 'Enter security characters');
            inputRow.appendChild(input);

            const hint = document.createElement('div');
            hint.className = 'aegis-image-hint';
            hint.setAttribute('role', 'status');
            hint.setAttribute('aria-live', 'polite');
            hint.textContent = this.pendingSubmit ? 'Please enter the characters shown above.' : 'Case-insensitive';
            if (this.pendingSubmit) {
                hint.classList.add('aegis-image-hint-error');
            }

            box.appendChild(header);
            box.appendChild(frame);
            box.appendChild(inputRow);
            box.appendChild(hint);
            container.appendChild(box);

            if (this.pendingSubmit) {
                this.pendingSubmit = false;
                input.focus();
            }

            let notifiedSuccess = false;
            input.addEventListener('input', () => {
                const code = input.value.trim();
                if (code.length > 0) {
                    const payload = {
                        token: challenge.token,
                        powNonce: '0',
                        imageToken: challenge.image_token,
                        imageCode: code,
                        telemetry: {
                            webdriver: navigator.webdriver === true,
                            durationMs: Math.max(0, Date.now() - this.startedAt)
                        }
                    };
                    this.resolvedPayload = btoa(JSON.stringify(payload));
                    this.injectHiddenField(this.resolvedPayload);
                    hint.classList.remove('aegis-image-hint-error');
                    if (code.length >= expectedLength) {
                        hint.textContent = 'Ready to submit';
                        if (!notifiedSuccess && typeof this.options.onSuccess === 'function') {
                            notifiedSuccess = true;
                            this.options.onSuccess(this.resolvedPayload);
                        }
                    } else {
                        hint.textContent = 'Case-insensitive';
                    }
                } else {
                    this.resolvedPayload = null;
                    this.injectHiddenField('');
                    notifiedSuccess = false;
                    hint.classList.remove('aegis-image-hint-error');
                    hint.textContent = 'Case-insensitive';
                }
            });

            refreshBtn.addEventListener('click', () => {
                this.resolvedPayload = null;
                this.activeChallengeMode = null;
                this.injectHiddenField('');
                this.startedAt = Date.now();
                this.renderStatus('loading', 'Loading new image…');
                this.startChallengeFlow();
            });
        }

        renderInteractiveStepUp(challenge) {
            const container = document.getElementById(this.options.containerId);
            if (!container) return;

            this.activeChallengeMode = 'interactive';
            this.resolvedPayload = null;
            this.injectHiddenField('');
            container.replaceChildren();

            const puzzleWidth = Number(challenge.width) || 300;
            const puzzleHeight = Number(challenge.height) || 150;
            const pieceSize = 40;
            const maxX = Math.max(40, puzzleWidth - pieceSize);

            const box = document.createElement('div');
            box.className = 'aegis-interactive-box';
            box.setAttribute('role', 'region');
            box.setAttribute('aria-label', 'Security puzzle');

            const header = document.createElement('div');
            header.className = 'aegis-interactive-header';

            const title = document.createElement('span');
            title.className = 'aegis-interactive-title';
            title.textContent = 'Slide piece to fit the puzzle';
            header.appendChild(title);

            const refreshBtn = document.createElement('button');
            refreshBtn.type = 'button';
            refreshBtn.className = 'aegis-image-refresh';
            refreshBtn.setAttribute('aria-label', 'Refresh puzzle');
            refreshBtn.textContent = '↻ Refresh';
            header.appendChild(refreshBtn);
            box.appendChild(header);

            let pieceEl = null;
            if (typeof challenge.bg_image === 'string' && typeof challenge.piece_image === 'string') {
                const stage = document.createElement('div');
                stage.className = 'aegis-puzzle-stage';
                stage.style.width = `${puzzleWidth}px`;
                stage.style.height = `${puzzleHeight}px`;

                const bgImg = document.createElement('img');
                bgImg.className = 'aegis-puzzle-bg';
                bgImg.src = challenge.bg_image;
                bgImg.alt = 'Security puzzle background';
                bgImg.width = puzzleWidth;
                bgImg.height = puzzleHeight;
                bgImg.draggable = false;
                stage.appendChild(bgImg);

                pieceEl = document.createElement('img');
                pieceEl.className = 'aegis-puzzle-piece';
                pieceEl.src = challenge.piece_image;
                pieceEl.alt = 'Puzzle piece';
                pieceEl.width = pieceSize;
                pieceEl.height = pieceSize;
                pieceEl.draggable = false;
                pieceEl.style.top = `${Number(challenge.piece_y) || 20}px`;
                pieceEl.style.left = '0px';
                stage.appendChild(pieceEl);

                box.appendChild(stage);
            }

            const track = document.createElement('div');
            track.className = 'aegis-slider-track';
            track.style.width = `${puzzleWidth}px`;

            const handle = document.createElement('div');
            handle.className = 'aegis-slider-handle';
            handle.tabIndex = 0;
            handle.setAttribute('role', 'slider');
            handle.setAttribute('aria-valuemin', '0');
            handle.setAttribute('aria-valuemax', String(maxX));
            handle.setAttribute('aria-valuenow', '0');
            handle.setAttribute('aria-label', 'Drag slider or use arrow keys to align puzzle piece');
            const arrow = document.createElement('span');
            arrow.textContent = '↔';
            handle.appendChild(arrow);
            track.appendChild(handle);
            box.appendChild(track);

            const hint = document.createElement('div');
            hint.className = 'aegis-interactive-hint';
            hint.setAttribute('role', 'status');
            hint.setAttribute('aria-live', 'polite');
            hint.textContent = this.pendingSubmit ? 'Please slide the puzzle piece into place.' : 'Drag slider and release to verify';
            if (this.pendingSubmit) {
                hint.classList.add('aegis-image-hint-error');
                this.pendingSubmit = false;
            }
            box.appendChild(hint);

            container.appendChild(box);

            let isDragging = false;
            let currentX = 0;

            const updatePosition = (x) => {
                currentX = Math.max(0, Math.min(maxX, x));
                const handleMax = Math.max(10, track.clientWidth - 36);
                const handleLeft = (currentX / maxX) * handleMax;
                handle.style.left = `${handleLeft}px`;
                handle.setAttribute('aria-valuenow', String(Math.round(currentX)));
                if (pieceEl) {
                    pieceEl.style.left = `${currentX}px`;
                }
            };

            const finalizeSlide = () => {
                const payload = {
                    token: challenge.token,
                    powNonce: '0',
                    puzzleToken: challenge.puzzle_token || challenge.token,
                    sliderX: Math.round(currentX),
                    telemetry: {
                        webdriver: navigator.webdriver === true,
                        durationMs: Math.max(0, Date.now() - this.startedAt)
                    }
                };

                this.resolvedPayload = btoa(JSON.stringify(payload));
                this.injectHiddenField(this.resolvedPayload);
                hint.classList.remove('aegis-image-hint-error');
                hint.textContent = 'Position captured — ready to submit';

                if (typeof this.options.onSuccess === 'function') {
                    this.options.onSuccess(this.resolvedPayload);
                }

                if (this.pendingSubmit && this.form) {
                    this.pendingSubmit = false;
                    this.form.requestSubmit();
                }
            };

            const onMove = (clientX) => {
                if (!isDragging) return;
                const rect = track.getBoundingClientRect();
                const ratio = (clientX - rect.left - 16) / Math.max(1, rect.width - 36);
                updatePosition(ratio * maxX);
            };

            const onEnd = () => {
                if (!isDragging) return;
                isDragging = false;
                window.removeEventListener('mousemove', onMouseMove);
                window.removeEventListener('mouseup', onEnd);
                window.removeEventListener('touchmove', onTouchMove);
                window.removeEventListener('touchend', onEnd);
                finalizeSlide();
            };

            const onMouseMove = (e) => onMove(e.clientX);
            const onTouchMove = (e) => e.touches[0] && onMove(e.touches[0].clientX);

            handle.addEventListener('mousedown', () => {
                isDragging = true;
                window.addEventListener('mousemove', onMouseMove);
                window.addEventListener('mouseup', onEnd);
            });

            handle.addEventListener('touchstart', () => {
                isDragging = true;
                window.addEventListener('touchmove', onTouchMove, { passive: true });
                window.addEventListener('touchend', onEnd);
            }, { passive: true });

            handle.addEventListener('keydown', (e) => {
                if (e.key === 'ArrowRight' || e.key === 'ArrowUp') {
                    e.preventDefault();
                    updatePosition(currentX + 5);
                } else if (e.key === 'ArrowLeft' || e.key === 'ArrowDown') {
                    e.preventDefault();
                    updatePosition(currentX - 5);
                } else if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    finalizeSlide();
                }
            });

            refreshBtn.addEventListener('click', () => {
                this.resolvedPayload = null;
                this.activeChallengeMode = null;
                this.injectHiddenField('');
                this.startedAt = Date.now();
                this.renderStatus('loading', 'Loading new puzzle…');
                this.startChallengeFlow();
            });
        }

        injectHiddenField(payload) {
            const container = document.getElementById(this.options.containerId);
            const target = this.form || container;
            let input = Array.from(target.querySelectorAll('input[type="hidden"]')).find(el => el.name === this.options.inputName);
            if (!input) {
                input = document.createElement('input');
                input.type = 'hidden';
                input.name = this.options.inputName;
                target.appendChild(input);
            }
            input.value = payload;
        }

        renderStatus(status, message) {
            const container = document.getElementById(this.options.containerId);
            if (!container) return;
            this.activeChallengeMode = null;
            container.replaceChildren();

            const badge = document.createElement('div');
            badge.className = `aegis-badge aegis-${status}`;
            badge.setAttribute('role', 'status');
            badge.setAttribute('aria-live', 'polite');

            const text = document.createElement('span');
            text.className = 'aegis-text';
            text.textContent = message;
            badge.appendChild(text);

            if (status === 'error') {
                const retry = document.createElement('button');
                retry.type = 'button';
                retry.className = 'aegis-retry';
                retry.textContent = 'Retry';
                retry.addEventListener('click', () => {
                    this.startedAt = Date.now();
                    this.renderStatus('loading', 'Retrying security check…');
                    this.startChallengeFlow();
                });
                badge.appendChild(retry);
            }

            container.appendChild(badge);
        }

        getPayload() {
            return this.resolvedPayload;
        }

        destroy() {
            if (this.form && this.submitHandler) {
                this.form.removeEventListener('submit', this.submitHandler);
            }
        }
    }

    return AegisClient;
}));
