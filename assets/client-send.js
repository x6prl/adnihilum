/*
 * Copyright (C) 2026 adnihilum authors
 *
 * This file is part of adnihilum.
 *
 * adnihilum is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * adnihilum is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with adnihilum.  If not, see <https://www.gnu.org/licenses/>.
 */
// SPDX-License-Identifier: GPL-3.0-or-later

(function () {
	const shared = window.AdNihilumShared;
	let suppressGeneratedStateReset = false;

	let attachmentState = {
		file: null,
		blob: null,
		mime: null,
		url: null,
		generation: 0,
		status: 'empty'
	};

	const ATTACHMENT_HEADER_SIZE = 10;
	const ATTACHMENT_MIME_MAX_SIZE = 255;

	const IMAGE_MAX_EDGE = 1920;
	const IMAGE_MAX_ATTEMPTS = 5;
	const IMAGE_QUALITIES = [0.86, 0.74];

	const IMAGE_EXTENSIONS =
		/\.(avif|bmp|gif|heic|heif|jpe?g|png|tiff?|webp)$/i;

	function maxAttachmentSize(noteSize, mimeSize, hasPassword) {
		return shared.BLOB_SIZE_MAX -
			shared.NONCE_SIZE -
			shared.SALT_SIZE -
			shared.BLOB_TYPE_SIZE -
			shared.AES_GCM_TAG_SIZE -
			(hasPassword ? shared.AES_GCM_TAG_SIZE : 0) -
			ATTACHMENT_HEADER_SIZE -
			mimeSize -
			noteSize;
	}

	function asciiAt(bytes, offset, value) {
		if (offset + value.length > bytes.length)
			return false;

		for (let i = 0; i < value.length; ++i) {
			if (bytes[offset + i] !== value.charCodeAt(i))
				return false;
		}

		return true;
	}

	async function looksLikeImage(file) {
		if ((file.type || '').toLowerCase().startsWith('image/') ||
			IMAGE_EXTENSIONS.test(file.name)) {
			return true;
		}

		const bytes = new Uint8Array(
			await file.slice(0, 512).arrayBuffer()
		);

		const isJpeg =
			bytes[0] === 0xff &&
			bytes[1] === 0xd8 &&
			bytes[2] === 0xff;

		const isPng =
			bytes[0] === 0x89 &&
			asciiAt(bytes, 1, 'PNG\r\n\x1a\n');

		const isGif =
			asciiAt(bytes, 0, 'GIF87a') ||
			asciiAt(bytes, 0, 'GIF89a');

		const isBmp = asciiAt(bytes, 0, 'BM');

		const isWebp =
			asciiAt(bytes, 0, 'RIFF') &&
			asciiAt(bytes, 8, 'WEBP');

		const isTiff =
			(bytes[0] === 0x49 && bytes[1] === 0x49 &&
				bytes[2] === 0x2a && bytes[3] === 0) ||
			(bytes[0] === 0x4d && bytes[1] === 0x4d &&
				bytes[2] === 0 && bytes[3] === 0x2a);

		const isIsoImage =
			asciiAt(bytes, 4, 'ftyp') &&
			/^(avif|avis|heic|heix|hevc|mif1|msf1)$/.test(
				new TextDecoder().decode(bytes.subarray(8, 12))
			);

		return isJpeg || isPng || isGif || isBmp ||
			isWebp || isTiff || isIsoImage;
	}

	async function prepareAttachment(file, maxBytes) {
		const isImage = await looksLikeImage(file);

		if (!isImage) {
			return {
				blob: file,
				mime: file.type || 'application/octet-stream'
			};
		}

		let bitmap;

		try {
			bitmap = await createImageBitmap(file, {
				imageOrientation: 'from-image'
			});
		} catch (error) {
			throw new Error('Cannot safely decode image');
		}

		const canvas = document.createElement('canvas');
		let best = null;

		try {
			const { width, height } = bitmap;

			if (!width || !height || width * height > 40_000_000)
				throw new Error('Image dimensions too large');

			let scale = Math.min(
				1,
				IMAGE_MAX_EDGE / Math.max(width, height)
			);

			for (let attempt = 0; attempt < IMAGE_MAX_ATTEMPTS; ++attempt) {
				const w = Math.max(1, Math.round(width * scale));
				const h = Math.max(1, Math.round(height * scale));

				canvas.width = w;
				canvas.height = h;

				const canvas_ctx = canvas.getContext('2d');

				if (!canvas_ctx)
					throw new Error('Canvas unavailable');

				canvas_ctx.drawImage(bitmap, 0, 0, w, h);

				let smallestSize = Infinity;

				for (const quality of IMAGE_QUALITIES) {
					const blob = await new Promise((resolve, reject) => {
						canvas.toBlob(blob => {
							if (blob)
								resolve(blob);
							else
								reject(new Error('Image encoding failed'));
						}, 'image/webp', quality);
					});

					if (blob.type !== 'image/webp')
						throw new Error('WebP encoding unavailable');

					const result = {
						blob,
						mime: 'image/webp',
						width: w,
						height: h,
						quality
					};

					if (!best || blob.size < best.blob.size)
						best = result;

					if (blob.size <= maxBytes)
						return result;

					smallestSize = Math.min(smallestSize, blob.size);
				}

				if (maxBytes <= 0 || !smallestSize)
					break;

				scale *= 0.9 * Math.sqrt(maxBytes / smallestSize);
			}

			if (!best)
				throw new Error('Image encoding failed');

			return best;
		} finally {
			bitmap.close();
			canvas.width = 0;
			canvas.height = 0;
		}
	}

	async function handleAttachmentFile(file) {
		const generation = attachmentState.generation + 1;

		if (attachmentState.url)
			URL.revokeObjectURL(attachmentState.url);

		const preview = shared.$('attachmentPreview');
		const fileName = shared.$('attachmentFileName');
		const container = shared.$('attachmentPreviewContainer');
		const attachmentInfo = shared.$('attachmentInfo');

		if (preview) {
			preview.removeAttribute('src');
			preview.hidden = true;
		}

		if (fileName) {
			fileName.textContent = '';
			fileName.hidden = true;
		}

		if (container)
			container.hidden = true;

		if (attachmentInfo)
			attachmentInfo.textContent = '';

		attachmentState = {
			file,
			blob: null,
			mime: null,
			url: null,
			generation,
			status: file ? 'processing' : 'empty'
		};

		shared.setAttachmentUsage(0, attachmentState.status);

		if (!file)
			return;

		try {
			const noteBytes = shared.encoder.encode(
				shared.$('text')?.value || ''
			);

			const maxBytes = maxAttachmentSize(
				noteBytes.length,
				ATTACHMENT_MIME_MAX_SIZE,
				!!shared.$('optionalPassword')?.value
			);

			noteBytes.fill(0);

			const prepared = await prepareAttachment(
				file,
				Math.max(0, maxBytes)
			);

			if (generation !== attachmentState.generation)
				return;

			const mime = prepared.mime || 'application/octet-stream';
			const mimeSize = shared.encoder.encode(mime).length;

			if (mimeSize > ATTACHMENT_MIME_MAX_SIZE)
				throw new Error('MIME type too long');

			attachmentState.blob = prepared.blob;
			attachmentState.mime = mime;
			attachmentState.status = 'ready';

			if (mime === 'image/webp') {
				attachmentInfo.textContent =
					`WebP · ${prepared.width} × ${prepared.height} · ${prepared.quality * 100}%`;
				attachmentState.url = URL.createObjectURL(prepared.blob);

				preview.src = attachmentState.url;
				preview.hidden = false;
			} else if (fileName) {
				fileName.textContent = file.name || 'attachment';
				fileName.hidden = false;
			}

			if (container)
				container.hidden = false;

			shared.setAttachmentUsage(
				ATTACHMENT_HEADER_SIZE + mimeSize + prepared.blob.size,
				'ready'
			);
		} catch (error) {
			if (generation !== attachmentState.generation)
				return;

			console.error('Attachment preparation failed:', error);

			attachmentState.status = 'error';
			shared.setAttachmentUsage(0, 'error');
		}
	}

	function selectAttachmentFile(file, sourceInput = null) {
		const attachmentInput = shared.$('optionalAttachment');
		const imageInput = shared.$('optionalImage');

		if (attachmentInput && attachmentInput !== sourceInput)
			attachmentInput.value = '';

		if (imageInput && imageInput !== sourceInput)
			imageInput.value = '';

		clearGeneratedState();
		void handleAttachmentFile(file);
	}

	function setPrimaryButtonLabel(text, stateClass) {
		const button = shared.$('btnGetLink');
		const label = shared.$('btnGetLinkLabel');
		if (!button || !label)
			return;

		if (!button.dataset.defaultLabel)
			button.dataset.defaultLabel = label.textContent;

		button.classList.remove('is-busy', 'is-ready', 'is-success');
		if (stateClass)
			button.classList.add('is-' + stateClass);

		label.textContent = text ||
			button.dataset.defaultLabel ||
			'Create and copy link';
	}

	function resetPrimaryButton() {
		const button = shared.$('btnGetLink');
		setPrimaryButtonLabel(
			button ? button.dataset.defaultLabel : 'Create and copy link');
	}

	function clearGeneratedState() {
		if (suppressGeneratedStateReset)
			return;
		if (shared.state.link)
			shared.setLink(null, null, null);
		const note = shared.$('linkExpiryNote');
		if (note)
			note.hidden = true;
		resetPrimaryButton();
	}

	function clearAttachmentState() {
		if (attachmentState.url)
			URL.revokeObjectURL(attachmentState.url);

		const input = shared.$('optionalAttachment');
		const inputImage = shared.$('optionalImage');
		const preview = shared.$('attachmentPreview');
		const fileName = shared.$('attachmentFileName');
		const info = shared.$('attachmentInfo');
		const container = shared.$('attachmentPreviewContainer');

		if (input)
			input.value = '';
		if (inputImage)
			inputImage.value = '';

		if (preview) {
			preview.removeAttribute('src');
			preview.hidden = true;
		}

		if (fileName) {
			fileName.textContent = '';
			fileName.hidden = true;
		}

		if (info)
			info.textContent = '';

		if (container)
			container.hidden = true;

		attachmentState = {
			file: null,
			blob: null,
			mime: null,
			url: null,
			generation: attachmentState.generation + 1,
			status: 'empty'
		};

		shared.setAttachmentUsage(0, 'empty');
	}

	function friendlySendError(err) {
		const message = err && err.message ? err.message : String(err || '');
		if (/^Invalid service origin URL$/i.test(message))
			return shared.i18n('invalid_service_url');
		if (/^Origin must not include credentials$/i.test(message))
			return shared.i18n('origin_credentials');
		if (/^Origin must not include path, query, or fragment$/i.test(message))
			return shared.i18n('origin_path');
		if (/^Service origin must use https:\/\//i.test(message))
			return shared.i18n('origin_https');
		if (/^Key length mismatch$|^ID length mismatch$|^Invalid base64 data$/i.test(message))
			return shared.i18n('generated_invalid');
		if (/Failed to fetch|NetworkError|Load failed/i.test(message))
			return shared.i18n('service_unreachable');
		if (/POST .* 40[034]\b/i.test(message))
			return shared.i18n('server_refused');
		if (/POST .* 41[03]\b/i.test(message))
			return shared.i18n('server_busy');
		if (/POST .* 42[39]\b/i.test(message))
			return shared.i18n('rate_limited');
		if (/POST .* 5\d\d\b/i.test(message))
			return shared.i18n('server_failed');
		if (/^Attachment does not fit$/i.test(message))
			return shared.i18n('attachment_too_large');
		return shared.i18n('create_secret_failed');
	}

	function showSendError(err) {
		shared.showPopup(shared.i18n('create_link_error'), friendlySendError(err));
	}

	function setInputsDisabled(isDisabled) {
		['btnGetLink', 'btnCopyLink', 'btnCopyLinkInline', 'btnCopyQrImage', 'optionalPassword', 'optionalAttachment', 'optionalImage'].forEach((id) => {
			const el = shared.$(id);
			if (el)
				el.disabled = isDisabled;
		});
		document.querySelectorAll('input[name=ttl]').forEach(radio => {
			radio.disabled = isDisabled;
		});
	}

	function shouldAutoScrollComposer() {
		if (typeof window === 'undefined' ||
			typeof window.matchMedia !== 'function') {
			return false;
		}
		return window.matchMedia('(max-width: 900px)').matches ||
			window.matchMedia('(pointer: coarse)').matches;
	}

	function scrollComposerToTop(target) {
		const SCROLL_DELAY = 30;
		if (!target || !shouldAutoScrollComposer())
			return;

		const composerPanel = target.closest('.composer-panel');
		const scrollTarget = composerPanel || target;
		const doScroll = () => {
			scrollTarget.scrollIntoView({
				block: 'start',
				inline: 'nearest',
				behavior: 'smooth',
			});
		};

		doScroll();
		if (typeof window.requestAnimationFrame === 'function')
			window.requestAnimationFrame(doScroll);
		setTimeout(doScroll, SCROLL_DELAY);
	}

	function bindComposerFieldAutoScroll(field) {
		const FIELD_SELECTED_SCROLL_DELAY = 40;
		let viewprotTimer = null;
		const triggerScroll = () => {
			scrollComposerToTop(field);
		}
		const handleViewportChange = () => {
			if (viewprotTimer != null)
				clearTimeout(viewprotTimer);
			viewprotTimer = setTimeout(() => {
				viewprotTimer = null;
				if (document.activeElement === field)
					triggerScroll();
			}, FIELD_SELECTED_SCROLL_DELAY);
		}

		field.addEventListener('focus', triggerScroll);
		field.addEventListener('click', triggerScroll);

		if (window.visualViewport && typeof window.visualViewport.addEventListener === 'function') {
			field.addEventListener('focus', () => {
				window.visualViewport.addEventListener('resize', handleViewportChange);
			});
			field.addEventListener('blur', () => {
				window.visualViewport.removeEventListener('resize', handleViewportChange);
				if (viewprotTimer != null) {
					clearTimeout(viewprotTimer);
					viewprotTimer = null;
				}
			})
		}
	}

	async function sendSecret() {
		const textField = shared.$('text');
		const passwordInput = shared.$('optionalPassword');

		if (!textField || !passwordInput)
			return;

		const attachmentFile = attachmentState.file;

		if (!textField.value && !attachmentFile) {
			resetPrimaryButton();
			textField.focus();
			shared.showPopup(
				shared.i18n('nothing_to_send'),
				shared.i18n('enter_secret')
			);
			return;
		}

		if (attachmentFile) {
			if (attachmentState.status === 'processing') {
				shared.showPopup(
					shared.i18n('create_link_error'),
					shared.i18n('preparing_attachment')
				);
				return;
			}

			if (attachmentState.status !== 'ready' ||
				!attachmentState.blob ||
				!attachmentState.mime) {
				shared.showPopup(
					shared.i18n('create_link_error'),
					shared.i18n('attachment_processing_failed')
				);
				return;
			}
		}

		shared.clearPendingSecret();
		shared.lockTextarea(true);
		setInputsDisabled(true);
		setPrimaryButtonLabel(shared.i18n('creating_link'), 'busy');

		let keyBytes = null;
		let nonce = null;
		let salt = null;

		let noteBytes = null;
		let attachmentBytes = null;
		let mimeBytes = null;

		let payload = null;
		let taggedPayload = null;
		let ciphertext = null;
		let blob = null;

		let passwordValue = null;

		try {
			const origin = shared.getOrigin();

			passwordValue = passwordInput.value;

			const hasPassword = passwordValue.length > 0;
			const hasAttachment = !!attachmentFile;

			/*
			 * PAYLOAD
			 */

			noteBytes = shared.encoder.encode(textField.value);

			if (hasAttachment) {
				mimeBytes = shared.encoder.encode(attachmentState.mime);

				if (mimeBytes.length > ATTACHMENT_MIME_MAX_SIZE)
					throw new Error('MIME type too long');

				const maxFileSize = maxAttachmentSize(
					noteBytes.length,
					mimeBytes.length,
					hasPassword
				);

				if (maxFileSize < 0 ||
					attachmentState.blob.size > maxFileSize) {
					throw new Error('Attachment does not fit');
				}

				attachmentBytes = new Uint8Array(
					await attachmentState.blob.arrayBuffer()
				);

				const totalPayloadSize =
					ATTACHMENT_HEADER_SIZE +
					mimeBytes.length +
					noteBytes.length +
					attachmentBytes.length;

				payload = new Uint8Array(totalPayloadSize);

				const view = new DataView(payload.buffer);

				view.setUint16(0, mimeBytes.length, true);
				view.setUint32(2, noteBytes.length, true);
				view.setUint32(6, attachmentBytes.length, true);

				let offset = ATTACHMENT_HEADER_SIZE;

				payload.set(mimeBytes, offset);
				offset += mimeBytes.length;

				payload.set(noteBytes, offset);
				offset += noteBytes.length;

				payload.set(attachmentBytes, offset);

				attachmentBytes.fill(0);
				attachmentBytes = null;

				noteBytes.fill(0);
				noteBytes = null;
			} else {
				payload = noteBytes;
				noteBytes = null;
			}

			/*
			 * KEY GENERATION
			 */

			keyBytes = crypto.getRandomValues(new Uint8Array(shared.KEY_SIZE));
			nonce = crypto.getRandomValues(new Uint8Array(shared.NONCE_SIZE));
			salt = crypto.getRandomValues(new Uint8Array(shared.SALT_SIZE));

			const keyedIdBytes = await shared.deriveKeyedIdFromKeyAndSalt(keyBytes, salt);

			const keyedIdBase64Url = shared.base64UrlEncode(keyedIdBytes);
			const aad = shared.encoder.encode('keyedId=' + keyedIdBase64Url);

			/*
			 * OPTIONAL PASSWORD ENCRYPTION
			 */

			if (hasPassword) {
				let passwordKey;
				try {
					passwordKey = await shared.derivePasswordKey(
						passwordValue, salt, ['encrypt']);
				} finally {
					passwordInput.value = '';
					passwordValue = null;
				}
				const wrappedBuffer = await crypto.subtle.encrypt(
					{ name: 'AES-GCM', iv: nonce, additionalData: aad },
					passwordKey,
					payload);
				payload.fill(0);
				payload = new Uint8Array(wrappedBuffer);
			}

			/*
			 * BLOB TYPE TAG
			 */

			const tagBytes = hasAttachment ?
				(hasPassword ?
					shared.BLOB_TYPE_PASSWORD_WITH_ATTACHMENT :
					shared.BLOB_TYPE_TEXT_WITH_ATTACHMENT) :
				(hasPassword ?
					shared.BLOB_TYPE_PASSWORD :
					shared.BLOB_TYPE_TEXT);

			taggedPayload = new Uint8Array(
				shared.BLOB_TYPE_SIZE + payload.length
			);

			taggedPayload.set(tagBytes, 0);
			taggedPayload.set(payload, shared.BLOB_TYPE_SIZE);

			/*
			 * OUTER ENCRYPTION
			 */

			const aesKey = await crypto.subtle.importKey(
				'raw',
				keyBytes,
				{ name: 'AES-GCM', length: shared.KEY_SIZE * 8 },
				false,
				['encrypt']);
			ciphertext = new Uint8Array(await crypto.subtle.encrypt(
				{ name: 'AES-GCM', iv: nonce, additionalData: aad },
				aesKey,
				taggedPayload));

			taggedPayload.fill(0);
			taggedPayload = null;
			payload.fill(0);
			payload = null;

			blob = new Uint8Array(nonce.length + salt.length + ciphertext.length);
			blob.set(nonce, 0);
			blob.set(salt, nonce.length);
			blob.set(ciphertext, nonce.length + salt.length);
			if (blob.length > shared.BLOB_SIZE_MAX) {
				resetPrimaryButton();
				shared.showPopup(shared.i18n('secret_too_large'),
					shared.i18n('shorten_secret'));
				return;
			}

			/*
			 * UPLOAD
			 */

			const ttlChooser = document.querySelector('input[name=ttl]:checked');
			const ttlChooserValueInt = ttlChooser ? parseInt(ttlChooser.value, 10) : 8;
			const ttlHours = Number.isFinite(ttlChooserValueInt) && ttlChooserValueInt > 0 ? ttlChooserValueInt : 8;

			const url = shared.normalizeOrigin(origin) + '/blob/' +
				shared.bytesToHex(keyedIdBytes) +
				(ttlHours ? '?ttl=' + encodeURIComponent(ttlHours) : '');
			const res = await fetch(url, {
				method: 'POST',
				body: blob,
			});
			if (!res.ok) {
				const responseText = await shared.safeText(res);
				throw new Error(`POST ${url} ${res.status}: ${responseText || res.statusText}`);
			}

			// NOTE: now we can get actual blob ID from server response, which come in binary format
			const blobIdBytes = new Uint8Array(await res.arrayBuffer());

			if (blobIdBytes.length !== shared.ID_SIZE)
				throw new Error('ID length mismatch');

			// first 64 bits should be equal
			if (!shared.isEqualFirst8B(keyedIdBytes, blobIdBytes)) {
				const err = new Error(
					`ID mismatch: keyed ID' (${keyedIdBase64Url}), but provided blob ID is (${shared.base64UrlEncode(blobIdBytes)}). Their first halfs should be equal.`);
				err.name = 'IdMismatchError';
				throw err;
			}

			passwordInput.value = ''; // clearing password field
			shared.setLink(origin, shared.base64UrlEncode(blobIdBytes),
				shared.base64UrlEncode(keyBytes));

			const note = shared.$('linkExpiryNote');
			if (note) {
				const expiry = new Date(Date.now() + ttlHours * 3600 * 1000);
				const time = expiry.toLocaleString(
					document.documentElement.lang || undefined,
					{ dateStyle: 'medium', timeStyle: 'short' });

				note.textContent = shared
					.i18n('ttl_expires_at')
					.replace('{time}', time);
				note.hidden = false;
			}

			try {
				if (typeof navigator === 'undefined' ||
					!navigator.clipboard ||
					typeof navigator.clipboard.writeText !== 'function') {
					throw new Error('Clipboard API unavailable');
				}
				await navigator.clipboard.writeText(shared.state.link);
				setPrimaryButtonLabel(shared.i18n('link_copied'), 'success');
			} catch (copyErr) {
				console.error(copyErr);
				setPrimaryButtonLabel(shared.i18n('link_ready'), 'ready');
				shared.showPopup(shared.i18n('link_created'),
					shared.i18n('clipboard_text_unavailable'));
			}

			// NOTE: randomize text field background in order to
			// notify the user that something was changed
			if (textField)
				textField.style.backgroundColor =
					`hsl(${Math.floor(Math.random() * 360)} 35% 10%)`;
		} catch (err) {
			console.error(err);
			resetPrimaryButton();
			showSendError(err);
		} finally {
			noteBytes?.fill(0);
			attachmentBytes?.fill(0);
			mimeBytes?.fill(0);
			payload?.fill(0);
			taggedPayload?.fill(0);
			ciphertext?.fill(0);
			blob?.fill(0);
			keyBytes?.fill(0);
			nonce?.fill(0);
			salt?.fill(0);
			passwordValue = null; // is a string

			suppressGeneratedStateReset = true;
			shared.lockTextarea(false);
			suppressGeneratedStateReset = false;
			setInputsDisabled(false);

			const copyBtn = shared.$('btnCopyLink');
			const qrBtn = shared.$('btnCopyQrImage');
			if (copyBtn)
				copyBtn.disabled = false;
			if (qrBtn)
				qrBtn.disabled = false;
		}
	}

	function init() {
		const btnGetLink = shared.$('btnGetLink');
		const btnCopyLink = shared.$('btnCopyLink');
		const btnCopyLinkInline = shared.$('btnCopyLinkInline'); // NOTE: only in client.html
		const btnCopyQrImage = shared.$('btnCopyQrImage');

		const optionalAttachmentField = shared.$('optionalAttachment');
		const optionalImageField = shared.$('optionalImage');
		const optionalPasswordField = shared.$('optionalPassword');
		const textArea = shared.$('text');

		if (!btnGetLink || !btnCopyLink || !optionalPasswordField || !textArea) {
			return;
		}

		if (shared.state.originalPlaceholder === null) {
			const initial = textArea.getAttribute('placeholder');
			shared.state.originalPlaceholder =
				typeof initial === 'string' ? initial : '';
		}

		btnGetLink.addEventListener('click', () => { void sendSecret(); });
		btnCopyLink.addEventListener('click', shared.copyLink);
		btnCopyLinkInline && btnCopyLinkInline.addEventListener('click', shared.copyLink); // NOTE: because only in client.html
		if (btnCopyQrImage)
			btnCopyQrImage.addEventListener('click', () => {
				void shared.copyQrImage().catch(error => {
					console.error('Failed to copy QR image:', error);
					shared.showPopup(shared.i18n('link_created'), shared.i18n('clipboard_image_unavailable'));
				});
			});

		textArea.addEventListener('keydown', event => {
			const modifierPressed = shared.isMacLike ? event.metaKey : event.ctrlKey;
			if (event.key === 'Enter' && modifierPressed) {
				if (!event.repeat)
					void sendSecret();
				event.preventDefault();
			}
		});

		textArea.addEventListener('paste', event => {
			const clipboard = event.clipboardData;

			if (!clipboard)
				return;

			let file = null;

			for (const item of clipboard.items) {
				if (item.kind !== 'file')
					continue;
				file = item.getAsFile();
				if (file)
					break;
			}

			file ||= clipboard.files?.[0] || null;

			if (!file)
				return;

			event.preventDefault();

			const pastedText = clipboard.getData('text/plain');

			if (pastedText) {
				textArea.setRangeText(
					pastedText,
					textArea.selectionStart,
					textArea.selectionEnd,
					'end'
				);

				textArea.dispatchEvent(new Event('input', { bubbles: true }));
			}

			selectAttachmentFile(file);
		});

		[optionalAttachmentField, optionalImageField].forEach(input => {
			input?.addEventListener('click', () => {
				input.value = '';
			});
		});

		if (optionalAttachmentField) {
			optionalAttachmentField.addEventListener('change', () => {
				selectAttachmentFile(
					optionalAttachmentField.files?.[0] || null,
					optionalAttachmentField
				);
			});
		}

		if (optionalImageField) {
			optionalImageField.addEventListener('change', () => {
				selectAttachmentFile(
					optionalImageField.files?.[0] || null,
					optionalImageField
				);
			});
		}
		optionalPasswordField.addEventListener('keydown', event => {
			const modifierPressed = shared.isMacLike ?
				event.metaKey : event.ctrlKey;
			if (event.key === 'Enter' && modifierPressed) {
				if (!event.repeat)
					void sendSecret();
				event.preventDefault();
			}
		});

		shared.setPageScrubber(clearAttachmentState);

		textArea.addEventListener('input', clearGeneratedState);
		optionalPasswordField.addEventListener('input', clearGeneratedState);
		bindComposerFieldAutoScroll(textArea);
		bindComposerFieldAutoScroll(optionalPasswordField);

		resetPrimaryButton();
	}

	window.AdNihilumSend = { init };
})();
