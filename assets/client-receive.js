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

	function setViewerText(message, tone = '') {
		const textField = shared.$('text');
		if (!textField)
			return;
		textField.classList.remove('receive-state-info', 'receive-state-error');
		if (tone === 'info' || tone === 'error')
			textField.classList.add('receive-state-' + tone);
		textField.textContent = message;
		textField.dispatchEvent(new Event('input', { bubbles: true }));
		syncCopyButtonState();
	}

	function friendlyReceiveError(err) {
		const message = err && err.message ? err.message : String(err || '');
		if (err && err.name === 'IdMismatchError')
			return shared.i18n('broken_link');
		if (/Invalid base64 data|Key length mismatch|ID length mismatch/i.test(message))
			return shared.i18n('broken_link');
		if (/GET .* (404|410)\b/i.test(message))
			return shared.i18n('secret_unavailable');
		if (/Blob is too small|Unsupported blob type|Decrypted payload missing type tag|Invalid attachment payload/i.test(message))
			return shared.i18n('secret_damaged');
		if (/Failed to prepare password protected payload/i.test(message))
			return shared.i18n('secret_prepare_failed');
		return shared.i18n('open_secret_failed');
	}

	function syncCopyButtonState() {
		const textField = shared.$('text');
		const copyBtn = shared.$('copySecretBtn');
		if (!textField || !copyBtn)
			return;
		copyBtn.disabled = !textField.textContent;
	}

	let receivedAttachmentUrl = null;

	const ATTACHMENT_HEADER_SIZE = 10;
	const ATTACHMENT_MIME_MAX_SIZE = 255;

	function clearReceivedAttachment() {
		if (receivedAttachmentUrl) {
			URL.revokeObjectURL(receivedAttachmentUrl);
			receivedAttachmentUrl = null;
		}

		const container = shared.$('receivedAttachment');
		const image = shared.$('receivedAttachmentImage');
		const link = shared.$('receivedAttachmentLink');

		if (image) {
			image.removeAttribute('src');
			image.hidden = true;
		}

		if (link) {
			link.removeAttribute('href');
			link.hidden = true;
		}

		if (container)
			container.hidden = true;
	}

	function parseAttachmentPayload(bytes) {
		if (bytes.length < ATTACHMENT_HEADER_SIZE)
			throw new Error('Invalid attachment payload');

		const view = new DataView(
			bytes.buffer,
			bytes.byteOffset,
			bytes.byteLength
		);

		const mimeSize = view.getUint16(0, true);
		const noteSize = view.getUint32(2, true);
		const attachmentSize = view.getUint32(6, true);

		if (mimeSize > ATTACHMENT_MIME_MAX_SIZE)
			throw new Error('Invalid attachment payload');

		const mimeOffset = ATTACHMENT_HEADER_SIZE;
		const noteOffset = mimeOffset + mimeSize;
		const attachmentOffset = noteOffset + noteSize;

		if (attachmentOffset > bytes.length ||
			attachmentSize !== bytes.length - attachmentOffset) {
			throw new Error('Invalid attachment payload');
		}

		let mime = shared.decoder.decode(
			bytes.subarray(mimeOffset, noteOffset)
		);

		if (!/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/i.test(mime))
			mime = 'application/octet-stream';

		return {
			mime,
			noteBytes: bytes.subarray(noteOffset, attachmentOffset),
			attachmentBytes: bytes.subarray(attachmentOffset)
		};
	}

	function showReceivedAttachment(mime, bytes) {
		const container = shared.$('receivedAttachment');
		const image = shared.$('receivedAttachmentImage');
		const link = shared.$('receivedAttachmentLink');

		if (!container || !link)
			throw new Error('Attachment display unavailable');

		const blob = new Blob([bytes], { type: mime });

		receivedAttachmentUrl = URL.createObjectURL(blob);

		link.href = receivedAttachmentUrl;
		link.download = mime === 'image/webp' ?
			'attachment.webp' : 'attachment';

		link.textContent = shared.i18n('download_attachment');
		link.hidden = false;

		// Images sent by the sender are always sanitized WebP.
		// Do not render arbitrary attachment MIME types as images.
		if (mime === 'image/webp' && image) {
			image.src = receivedAttachmentUrl;
			image.alt = '';
			image.hidden = false;
		}

		container.hidden = false;
	}

	function renderDecryptedPayload(blobTypeTagValue, payloadBytes) {
		const hasAttachment =
			blobTypeTagValue ===
			shared.BLOB_TYPE_TEXT_WITH_ATTACHMENT_VALUE ||
			blobTypeTagValue ===
			shared.BLOB_TYPE_PASSWORD_WITH_ATTACHMENT_VALUE;

		if (!hasAttachment) {
			shared.$('receivedNote').hidden = !payloadBytes.length;
			setViewerText(shared.decoder.decode(payloadBytes));
			clearReceivedAttachment();
			return;
		}

		const parsed = parseAttachmentPayload(payloadBytes);
		const note = shared.decoder.decode(parsed.noteBytes);
		shared.$('receivedNote').hidden = !note;
		setViewerText(note);

		showReceivedAttachment(parsed.mime, parsed.attachmentBytes);
	}

	async function tryToReceiveSecret() {
		clearReceivedAttachment();

		const info = shared.parseLocationHash(window.location.hash || '');

		shared.clearLocationHash();

		if (!info) {
			setViewerText(shared.i18n('open_full_link'), 'info');
			return;
		}

		shared.clearPendingSecret();
		shared.lockTextarea(true);
		setViewerText(shared.i18n('receiving_secret'), 'info');

		let keyBytes = null;
		let buf = null;
		let plaintextBytes = null;
		let keyedIdBytes = null;

		try {
			const origin = shared.getOrigin();
			keyBytes = shared.base64UrlDecode(info.bK);
			if (keyBytes.length !== shared.KEY_SIZE) {
				throw new Error('Key length mismatch');
			}
			const blobIdBytes = shared.base64UrlDecode(info.id);
			if (!blobIdBytes || blobIdBytes.length !== shared.ID_SIZE) {
				throw new Error('ID length mismatch');
			}

			const url = shared.normalizeOrigin(origin) + '/blob/' +
				shared.bytesToHex(blobIdBytes);
			const res = await fetch(url);
			if (!res.ok) {
				const responseText = await shared.safeText(res);
				throw new Error(`GET ${url} ${res.status}: ${responseText || res.statusText}`);
			}

			buf = new Uint8Array(await res.arrayBuffer());
			if (buf.length <= shared.NONCE_SIZE + shared.SALT_SIZE +
				shared.BLOB_TYPE_SIZE) {
				throw new Error('Blob is too small');
			}

			const nonce = buf.subarray(0, shared.NONCE_SIZE);
			const salt = buf.subarray(
				shared.NONCE_SIZE,
				shared.NONCE_SIZE + shared.SALT_SIZE);
			const ciphertext = buf.subarray(shared.NONCE_SIZE + shared.SALT_SIZE);

			keyedIdBytes = await shared.deriveKeyedIdFromKeyAndSalt(keyBytes, salt);
			// NOTE: checking only first 8 bytes; last 8 bytes are server-generated
			if (!shared.isEqualFirst8B(keyedIdBytes, blobIdBytes)) {
				const keyedIdBase64Url = shared.base64UrlEncode(keyedIdBytes);
				const err = new Error(
					`ID mismatch: keyed ID' (${keyedIdBase64Url}), but provided blob ID is (${info.id}). Their first halfs should be equal.`);
				err.name = 'IdMismatchError';
				throw err;
			}

			const aesKey = await crypto.subtle.importKey(
				'raw',
				keyBytes,
				{ name: 'AES-GCM', length: shared.KEY_SIZE * 8 },
				false,
				['decrypt']);
			// AAD is keyed ID, not blob id
			const aad = shared.encoder.encode('keyedId=' + shared.base64UrlEncode(keyedIdBytes));
			plaintextBytes = new Uint8Array(await crypto.subtle.decrypt(
				{ name: 'AES-GCM', iv: nonce, additionalData: aad },
				aesKey,
				ciphertext));

			if (plaintextBytes.length < shared.BLOB_TYPE_SIZE) {
				throw new Error('Decrypted payload missing type tag');
			}

			const blobTypeTagValue = (plaintextBytes[0] << 8) |
				plaintextBytes[1];

			const passwordProtected =
				blobTypeTagValue === shared.BLOB_TYPE_PASSWORD_VALUE ||
				blobTypeTagValue ===
				shared.BLOB_TYPE_PASSWORD_WITH_ATTACHMENT_VALUE;

			const supportedType =
				blobTypeTagValue === shared.BLOB_TYPE_TEXT_VALUE ||
				blobTypeTagValue === shared.BLOB_TYPE_PASSWORD_VALUE ||
				blobTypeTagValue ===
				shared.BLOB_TYPE_TEXT_WITH_ATTACHMENT_VALUE ||
				blobTypeTagValue ===
				shared.BLOB_TYPE_PASSWORD_WITH_ATTACHMENT_VALUE;

			if (!supportedType) {
				throw new Error('Unsupported blob type');
			}

			const payloadBytes = plaintextBytes.subarray(shared.BLOB_TYPE_SIZE);
			if (passwordProtected) {
				const nonceCopy = shared.cloneBytes(nonce);
				const saltCopy = shared.cloneBytes(salt);
				const ciphertextCopy = shared.cloneBytes(payloadBytes);
				if (!nonceCopy || !saltCopy || !ciphertextCopy) {
					throw new Error('Failed to prepare password protected payload');
				}

				shared.state.pendingSecret = {
					aad: aad,
					nonce: nonceCopy,
					salt: saltCopy,
					ciphertext: ciphertextCopy,
					blobTypeTagValue: blobTypeTagValue
				};
				plaintextBytes.fill(0);
				plaintextBytes = null;
				setViewerText('');
				shared.setDecryptionCardVisible(true);
				const passwordField = shared.$('decryptionPassword');
				if (passwordField) {
					passwordField.value = '';
					passwordField.focus();
				}

				return;
			}
			renderDecryptedPayload(blobTypeTagValue, payloadBytes);
		} catch (err) {
			console.error(err);
			shared.setDecryptionCardVisible(false);
			setViewerText(friendlyReceiveError(err), 'error');
			shared.clearPendingSecret();
		} finally {
			plaintextBytes?.fill(0);
			keyBytes?.fill(0);
			shared.lockTextarea(false);
		}
	}

	async function decryptPendingSecretWithPassword() {
		const pending = shared.state.pendingSecret;
		if (!pending || !pending.ciphertext) {
			setViewerText(shared.i18n('no_pending_secret'));
			return;
		}

		const passwordField = shared.$('decryptionPassword');
		if (!passwordField)
			return;

		const passwordValue = passwordField.value;
		if (!passwordValue) {
			passwordField.focus();
			return;
		}

		let plaintextBytes = null;
		let decrypted = false;

		try {
			setViewerText(shared.i18n('receiving_secret'), 'info');
			const passwordKey = await shared.derivePasswordKey(
				passwordValue,
				pending.salt,
				['decrypt']);
			plaintextBytes = new Uint8Array(await crypto.subtle.decrypt(
				{
					name: 'AES-GCM',
					iv: pending.nonce,
					additionalData: pending.aad,
				},
				passwordKey,
				pending.ciphertext));

			renderDecryptedPayload(
				pending.blobTypeTagValue,
				plaintextBytes
			);

			shared.setDecryptionCardVisible(false);
			decrypted = true;
		} catch (err) {
			console.error(err);
			setViewerText(shared.i18n('wrong_password'),
				'error');
			passwordField.select();
			passwordField.focus();
		} finally {
			if (decrypted)
				shared.clearPendingSecret();
			if (plaintextBytes)
				plaintextBytes.fill(0);
		}
	}

	function init() {
		const decryptBtn = shared.$('decryptBtn');
		const passwordField = shared.$('decryptionPassword');
		const copyBtn = shared.$('copySecretBtn');
		const textField = shared.$('text');

		if (decryptBtn) {
			decryptBtn.addEventListener('click',
				() => { void decryptPendingSecretWithPassword(); });
		}
		if (passwordField) {
			passwordField.addEventListener('keydown', (event) => {
				if (event.key === 'Enter') {
					event.preventDefault();
					void decryptPendingSecretWithPassword();
				}
			});
		}
		if (copyBtn) {
			const defaultCopyLabel = copyBtn.textContent;
			copyBtn.addEventListener('click', () => {
				void (async function () {
					const currentText = shared.$('text');
					if (!currentText || !currentText.textContent ||
						currentText.classList.contains('receive-state-error') ||
						currentText.classList.contains('receive-state-info')) {
						return;
					}
					try {
						await navigator.clipboard.writeText(currentText.textContent);
						copyBtn.textContent = shared.i18n('copied');
						setTimeout(() => {
							copyBtn.textContent = defaultCopyLabel;
						}, 1200);
					} catch (err) {
						console.error(err);
						copyBtn.textContent = shared.i18n('copy_failed');
						setTimeout(() => {
							copyBtn.textContent = defaultCopyLabel;
						}, 1200);
					}
				})();
			});
		}
		if (textField) {
			textField.addEventListener('input', syncCopyButtonState);
			syncCopyButtonState();
		}

		shared.setPageScrubber(clearReceivedAttachment);

		void tryToReceiveSecret();
	}

	window.AdNihilumReceive = { init };
})();
