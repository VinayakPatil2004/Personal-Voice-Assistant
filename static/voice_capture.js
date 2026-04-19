(() => {
    function mergeFloat32(chunks, length) {
        const result = new Float32Array(length);
        let offset = 0;
        for (const chunk of chunks) {
            result.set(chunk, offset);
            offset += chunk.length;
        }
        return result;
    }

    function floatTo16BitPCM(floatBuffer) {
        const out = new Int16Array(floatBuffer.length);
        for (let i = 0; i < floatBuffer.length; i += 1) {
            const s = Math.max(-1, Math.min(1, floatBuffer[i]));
            out[i] = s < 0 ? s * 0x8000 : s * 0x7fff;
        }
        return out;
    }

    function encodeWav(samples, sampleRate) {
        const bytesPerSample = 2;
        const blockAlign = bytesPerSample;
        const dataSize = samples.length * bytesPerSample;
        const buffer = new ArrayBuffer(44 + dataSize);
        const view = new DataView(buffer);
        let offset = 0;

        function writeString(str) {
            for (let i = 0; i < str.length; i += 1) {
                view.setUint8(offset, str.charCodeAt(i));
                offset += 1;
            }
        }

        writeString("RIFF");
        view.setUint32(offset, 36 + dataSize, true); offset += 4;
        writeString("WAVE");
        writeString("fmt ");
        view.setUint32(offset, 16, true); offset += 4;
        view.setUint16(offset, 1, true); offset += 2;
        view.setUint16(offset, 1, true); offset += 2;
        view.setUint32(offset, sampleRate, true); offset += 4;
        view.setUint32(offset, sampleRate * blockAlign, true); offset += 4;
        view.setUint16(offset, blockAlign, true); offset += 2;
        view.setUint16(offset, 16, true); offset += 2;
        writeString("data");
        view.setUint32(offset, dataSize, true); offset += 4;

        const pcm = floatTo16BitPCM(samples);
        for (let i = 0; i < pcm.length; i += 1, offset += 2) {
            view.setInt16(offset, pcm[i], true);
        }

        return buffer;
    }

    async function recordVoiceAsWavBase64(durationMs = 3000) {
        const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
        const audioContext = new (window.AudioContext || window.webkitAudioContext)();
        const source = audioContext.createMediaStreamSource(stream);
        const processor = audioContext.createScriptProcessor(4096, 1, 1);
        const chunks = [];
        let totalLength = 0;

        processor.onaudioprocess = (event) => {
            const input = event.inputBuffer.getChannelData(0);
            const copy = new Float32Array(input.length);
            copy.set(input);
            chunks.push(copy);
            totalLength += copy.length;
        };

        source.connect(processor);
        processor.connect(audioContext.destination);

        await new Promise((resolve) => setTimeout(resolve, durationMs));

        processor.disconnect();
        source.disconnect();
        stream.getTracks().forEach((track) => track.stop());
        await audioContext.close();

        const merged = mergeFloat32(chunks, totalLength);
        let sumSq = 0;
        let peak = 0;
        for (let i = 0; i < merged.length; i += 1) {
            const v = merged[i];
            sumSq += v * v;
            const abs = Math.abs(v);
            if (abs > peak) {
                peak = abs;
            }
        }
        const rms = Math.sqrt(sumSq / Math.max(merged.length, 1));
        if (rms < 0.003 || peak < 0.012) {
            throw new Error("No clear speech captured. Please speak into microphone.");
        }

        const wavBuffer = encodeWav(merged, audioContext.sampleRate);
        const bytes = new Uint8Array(wavBuffer);
        let binary = "";
        for (let i = 0; i < bytes.byteLength; i += 1) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary);
    }

    window.recordVoiceAsWavBase64 = recordVoiceAsWavBase64;
})();
