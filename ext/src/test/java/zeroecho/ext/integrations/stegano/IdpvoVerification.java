/* *****************************************************************************
 * Copyright (C) 2026, Leo Galambos
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 * 3. All advertising materials mentioning features or use of this software must
 *    display the following acknowledgement:
 *    This product includes software developed by the Egothor project.
 *
 * 4. Neither the name of the copyright holder nor the names of its contributors
 *    may be used to endorse or promote products derived from this software without
 *    specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
 * ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 ******************************************************************************/
package zeroecho.ext.integrations.stegano;

import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.BitSet;
import java.util.HexFormat;
import java.util.zip.CRC32;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.MemoryCacheImageInputStream;
import javax.imageio.stream.MemoryCacheImageOutputStream;

/** Executes the independent I30 known answers against the I-DPVO qualification codec. */
final class IdpvoVerification {
    private static final HexFormat HEX = HexFormat.of();
    private static final int PNG_IHDR_END = 33;
    private static final int IDPV = 0x69645056;
    private static final int PNG_FRAME_BYTES = 12;
    private static final byte[] A5 = bytes(0xA5);
    private static final byte[] THREE_CYCLE_HEADER = HEX.parseHex(
            "5A494450010000000000000100000003"
            + "00000000000000000000000000000008789C030000000001"
            + "00000006000000030000000000000009789C63000000010001"
            + "00000002000000010000000000000009789C63000000010001");
    private static final byte[] BOUNDARY_HEADER = HEX.parseHex(
            "5A494450010000000000000100000002"
            + "00000007000000030000000100000009789C63000000010001"
            + "00000001000000020000000200000009789C63010000050005");
    private static final byte[] THREE_CYCLE_MARKED = bytes(99, 99, 100, 101, 101, 101, 102, 102, 104);
    private static final byte[] THREE_CYCLE_ORIGINAL = bytes(100, 100, 100, 101, 101, 101, 102, 102, 102);

    private IdpvoVerification() {}

    /**
     * Executes the mathematical, carrier, capacity and malformed-input cases.
     *
     * @param args unused command-line arguments
     * @throws IOException if a test PNG or codec operation fails
     */
    public static void main(String[] args) throws IOException {
        publishedCycle();
        zeroSlotCycle();
        threeCycleColdCarrier();
        cycleBoundaryRestoration();
        capacityAndRemainders();
        malformedCarriers();
    }

    static void publishedCycle() throws IOException {
        byte[] original = bytes(166, 165, 167, 164, 166, 165, 206, 210, 247, 247, 248, 204);
        byte[] marked = bytes(166, 165, 167, 163, 166, 165, 206, 210, 248, 247, 249, 203);
        byte[] stream = bytes(0xEC);
        BitSet membership = flags(0, 1, 2, 4, 5, 6, 7);
        DpvoEngine.Encoded encoded = DpvoEngine.encode(original, 3, 4, stream, 6);
        check(encoded != null, "Published example fits");
        assertBytes(marked, encoded.marked(), "Figures 4 and 5 final samples");
        check(encoded.members().equals(membership), "Published extrema membership");
        check(encoded.forwardSlots() == 5 && encoded.backwardSlots() == 1, "Published phase capacities");
        DpvoEngine.Decoded decoded = DpvoEngine.decode(marked, 3, 4, membership, 6);
        assertBytes(original, decoded.normalized(), "Published original samples");
        assertBytes(stream, decoded.stream(), "Published logical bits");

        byte[] pairs = bytes(97, 100, 103, 98, 101, 104);
        DpvoEngine.Encoded backward = DpvoEngine.encode(pairs, 6, 1, bytes(0xC0), 2);
        check(backward != null && backward.forwardSlots() == 0 && backward.backwardSlots() == 2,
                "Independent vector uses both backward groups");
        byte[] markedPairs = bytes(96, 100, 103, 98, 101, 105);
        assertBytes(markedPairs, backward.marked(), "Both inward changes");
        DpvoEngine.Decoded undone = DpvoEngine.decode(markedPairs, 6, 1, flags(0, 1, 2, 3), 2);
        assertBytes(pairs, undone.normalized(), "Both backward groups invert");
        assertBytes(bytes(0xC0), undone.stream(), "Both backward bits invert");
        System.out.println("publishedCycle ...5 forward, 1 backward and both backward groups ...ok");
    }

    static void zeroSlotCycle() throws IOException {
        byte[] original = bytes(100, 100, 100, 100, 100, 100, 101, 101, 101, 101, 101, 101,
                102, 102, 102, 102, 102, 102);
        byte[] expected = bytes(99, 99, 100, 100, 100, 100, 101, 101, 101, 101, 101, 101,
                102, 102, 103, 103, 102, 102);
        IdpvoCodec.Marked result = IdpvoCodec.embed(png(original, 6, 3), A5);
        check(result.cycles() == 2 && result.forwardSlots() == 12 && result.backwardSlots() == 0,
                "Horizontal zero-slot cycle is followed by vertical capacity");
        assertBytes(expected, samples(result.png(), 6, 3), "Two-cycle marked samples");
        ByteBuffer fields = readPrivateData(result.png());
        check(fields.getInt(12) == 2 && fields.getInt(16) == 0, "First cycle consumes zero bits");
        int second = 32 + fields.getInt(28);
        check(fields.getInt(second) == 8 && fields.getInt(second + 4) == 8,
                "Second cycle logical length and ambiguous flags");
        assertRecovery(result.png(), original, 6, 3, A5);
        System.out.println("zeroSlotCycle ...H no slots, V twelve slots, A5 ...ok");
    }

    static void threeCycleColdCarrier() throws IOException {
        byte[] body = THREE_CYCLE_HEADER;
        byte[] cold = coldThreeCyclePng();
        check(ByteBuffer.wrap(cold).getInt(PNG_IHDR_END + 8 + body.length) == 0xC34FC333,
                "Independent H/V/H chunk CRC");
        assertRecovery(cold, THREE_CYCLE_ORIGINAL, 3, 3, A5);

        IdpvoCodec.Marked encoded = IdpvoCodec.embed(png(THREE_CYCLE_ORIGINAL, 3, 3), A5);
        check(encoded.cycles() == 3 && encoded.forwardSlots() == 8 && encoded.backwardSlots() == 0,
                "H/V/H capacities match hand calculation");
        assertBytes(THREE_CYCLE_MARKED, samples(encoded.png(), 3, 3), "H/V/H final samples");
        ByteBuffer fields = readPrivateData(encoded.png());
        int second = 32 + fields.getInt(28);
        int third = second + 16 + fields.getInt(second + 12);
        check(fields.getInt(16) == 0 && fields.getInt(second) == 6 && fields.getInt(third) == 2,
                "Logical bit split across three cycles");
        check(encoded.sideBytes() == fields.capacity() + PNG_FRAME_BYTES, "Whole private chunk overhead");
        assertRecovery(encoded.png(), THREE_CYCLE_ORIGINAL, 3, 3, A5);
        System.out.println("threeCycleColdCarrier ...0+6+2 bits, nine exact samples ...ok");
    }

    static void cycleBoundaryRestoration() throws IOException {
        byte[] upperOriginal = bytes(100, 100, 254, 100, 100, 200, 100, 100, 200);
        DpvoEngine.Encoded horizontal = DpvoEngine.encode(upperOriginal, 3, 3, new byte[0], 0);
        check(horizontal != null && horizontal.forwardSlots() == 0 && horizontal.backwardSlots() == 0,
                "Zero-slot horizontal cycle can still move samples");
        assertBytes(bytes(100, 100, 255, 100, 100, 200, 100, 100, 201), horizontal.marked(),
                "Horizontal state raises a sample to 255");
        byte[] transposed = bytes(100, 100, 100, 100, 100, 100, 255, 200, 201);
        DpvoEngine.Encoded vertical = DpvoEngine.encode(transposed, 3, 3, bytes(0x80), 1);
        check(vertical != null && vertical.boundaries().equals(flags(6)), "Second cycle flags its intermediate 255");
        DpvoEngine.Decoded undone = DpvoEngine.decode(vertical.marked(), 3, 3, vertical.members(), 1);
        byte[] normalized = undone.normalized();
        check(Byte.toUnsignedInt(normalized[6]) == 254, "Intermediate 255 was normalized");
        DpvoEngine.restoreBoundaries(normalized, flags(6));
        assertBytes(transposed, normalized, "Inverse restores intermediate 255 before earlier cycle");

        byte[] original = bytes(1, 2, 3, 2, 3, 4, 3, 4, 5);
        byte[] marked = bytes(1, 1, 3, 1, 3, 4, 3, 4, 7);
        byte[] cold = cold(marked, BOUNDARY_HEADER);
        check(ByteBuffer.wrap(cold).getInt(PNG_IHDR_END + 8 + BOUNDARY_HEADER.length) == 0x4BDF0161,
                "Independent boundary cold chunk CRC");
        assertRecovery(cold, original, 3, 3, A5);
        IdpvoCodec.Marked result = IdpvoCodec.embed(png(original, 3, 3), A5);
        check(result.cycles() == 2 && result.forwardSlots() == 9 && result.backwardSlots() == 1,
                "Boundary example uses two cycles and a first-cycle backward bit");
        assertBytes(marked, samples(result.png(), 3, 3), "Repeated boundary forward vector");
        System.out.println("cycleBoundaryRestoration ...intermediate 0 and 255 recover in cycle order ...ok");
    }

    static void capacityAndRemainders() throws IOException {
        byte[] flat = bytes(128, 128, 128, 128, 128, 128, 128, 128, 128);
        byte[] input = png(flat, 3, 3);
        IdpvoCodec.Marked empty = IdpvoCodec.embed(input, new byte[0]);
        check(empty.cycles() == 1 && empty.forwardSlots() == 0 && empty.backwardSlots() == 0,
                "Empty input is framed as one full cycle");
        assertRecovery(empty.png(), flat, 3, 3, new byte[0]);
        rejects("no slots in a flat cover", () -> IdpvoCodec.embed(input, A5));
        rejects("capacity beyond three cycles", () -> IdpvoCodec.embed(png(THREE_CYCLE_ORIGINAL, 3, 3),
                bytes(0xA5, 0xA5)));
        byte[] saturated = new byte[1024 * 1024];
        Arrays.fill(saturated, (byte) 255);
        rejects("bounded all-255 cover", () -> IdpvoCodec.embed(png(saturated, 1024, 1024), bytes(0x80)));

        byte[] odd = bytes(100, 100, 100, 100, 101, 101, 101, 101, 102, 102, 102, 102,
                254, 254, 254, 255, 254, 254, 254, 255);
        IdpvoCodec.Marked remainder = IdpvoCodec.embed(png(odd, 4, 5), A5);
        check(remainder.cycles() == 2, "Complete vertical triples use columns left untouched by H");
        assertRecovery(remainder.png(), odd, 4, 5, A5);
        System.out.println("capacityAndRemainders ...empty, cap, saturation, 4 by 5 ...ok");
    }

    static void malformedCarriers() throws IOException {
        byte[] plain = png(THREE_CYCLE_MARKED, 3, 3);
        byte[] encoded = privateChunk(THREE_CYCLE_HEADER);
        byte[] valid = insert(plain, PNG_IHDR_END, encoded);
        rejects("missing private chunk", () -> IdpvoCodec.extract(plain));
        rejects("duplicate private chunk", () -> IdpvoCodec.extract(insert(valid, PNG_IHDR_END, encoded)));
        rejects("late private chunk", () -> IdpvoCodec.extract(insert(plain, plain.length - PNG_FRAME_BYTES, encoded)));
        byte[] badCrc = valid.clone();
        badCrc[PNG_IHDR_END + 8 + THREE_CYCLE_HEADER.length] ^= 1;
        rejects("private chunk CRC", () -> IdpvoCodec.extract(badCrc));
        rejects("truncated PNG", () -> IdpvoCodec.recover(Arrays.copyOf(valid, valid.length - 1)));
        rejects("unsupported private chunk magic", () -> recoverWithField(plain, 0, 0x5A494451));
        rejects("unsupported version", () -> recoverWithField(plain, 4, 0x02000000));
        rejects("nonzero reserved version bytes", () -> recoverWithField(plain, 4, 0x01000001));
        rejects("unsigned payload size overflow", () -> recoverWithField(plain, 8, 0xFFFFFFFF));
        rejects("zero cycles", () -> recoverWithField(plain, 12, 0));
        rejects("too many cycles", () -> recoverWithField(plain, 12, 4));
        rejects("nonzero bits in zero-slot horizontal prefix", () -> recoverWithField(plain, 16, 1));
        rejects("flag count past geometry", () -> recoverWithField(plain, 20, 7));
        rejects("boundary count past geometry", () -> recoverWithField(plain, 24, 10));
        rejects("compressed length past chunk", () -> recoverWithField(plain, 28, Integer.MAX_VALUE));
        rejects("trailing private body", () -> IdpvoCodec.recover(insert(plain, PNG_IHDR_END,
                privateChunk(Arrays.copyOf(THREE_CYCLE_HEADER, THREE_CYCLE_HEADER.length + 1)))));

        int secondHeader = 40;
        int thirdHeader = 65;
        byte[] lastMap = HEX.parseHex("789c63000000010001");
        byte[] badChecksum = lastMap.clone();
        badChecksum[badChecksum.length - 1] ^= 1;
        rejects("bad inner checksum", () -> recoverWithMap(plain, thirdHeader, badChecksum));
        rejects("truncated zlib", () -> recoverWithMap(plain, thirdHeader, Arrays.copyOf(lastMap, 7)));
        rejects("trailing zlib input", () -> recoverWithMap(plain, thirdHeader, Arrays.copyOf(lastMap, 10)));
        rejects("zlib dictionary", () -> recoverWithMap(plain, thirdHeader, compress(bytes(0), true)));
        rejects("excess inflated length", () -> recoverWithMap(plain, thirdHeader, compress(bytes(0, 0), false)));
        rejects("nonzero flag padding", () -> recoverWithMap(plain, thirdHeader, compress(bytes(0x80), false)));
        rejects("observed count mismatch", () -> recoverWithField(plain, secondHeader + 4, 2));
        rejects("inconsistent membership replay", () -> recoverWithMap(plain, secondHeader, compress(bytes(1), false)));
        byte[] invalidLengths = THREE_CYCLE_HEADER.clone();
        ByteBuffer.wrap(invalidLengths).putInt(secondHeader, 5).putInt(thirdHeader, 3);
        rejects("nonfinal cycle fails to exhaust slots", () -> IdpvoCodec.recover(insert(plain, PNG_IHDR_END,
                privateChunk(invalidLengths))));
        byte[] nonzeroPad = bytes(99, 99, 100, 100, 99, 100, 101, 101, 101, 101, 101, 101,
                102, 102, 103, 103, 102, 102);
        byte[] padHeader = HEX.parseHex("5A494450010000000000000100000002"
                + "00000000000000000000000000000008789C030000000001"
                + "00000008000000070000000000000009789C63000000010001");
        rejects("nonzero slot beyond logical stream", () -> IdpvoCodec.recover(insert(png(nonzeroPad, 6, 3),
                PNG_IHDR_END, privateChunk(padHeader))));

        rejects("too narrow PNG", () -> IdpvoCodec.embed(png(new byte[6], 2, 3), A5));
        rejects("too wide PNG", () -> IdpvoCodec.embed(png(new byte[1025 * 3], 1025, 3), A5));
        int[] unsupported = {BufferedImage.TYPE_BYTE_INDEXED, BufferedImage.TYPE_INT_RGB,
            BufferedImage.TYPE_USHORT_GRAY};
        for (int type : unsupported) {
            byte[] image = encodePng(new BufferedImage(3, 3, type));
            rejects("unsupported PNG image type " + type, () -> IdpvoCodec.embed(image, A5));
        }
        byte[] transparency = chunk(0x74524E53, bytes(0, 100));
        rejects("transparent grayscale PNG", () -> IdpvoCodec.embed(insert(plain, PNG_IHDR_END, transparency), A5));
        System.out.println("malformedCarriers ...bounds, header, CRC, zlib, maps, padding, PNG profile ...ok");
    }

    private static void recoverWithField(byte[] png, int offset, int replacement) throws IOException {
        byte[] modified = THREE_CYCLE_HEADER.clone();
        ByteBuffer.wrap(modified).putInt(offset, replacement);
        IdpvoCodec.recover(insert(png, PNG_IHDR_END, privateChunk(modified)));
    }

    private static void recoverWithMap(byte[] png, int offset, byte[] replacement) throws IOException {
        int payloadStart = offset + 16;
        int originalLength = ByteBuffer.wrap(THREE_CYCLE_HEADER).getInt(offset + 12);
        int suffixStart = payloadStart + originalLength;
        byte[] modified = ByteBuffer.allocate(THREE_CYCLE_HEADER.length - originalLength + replacement.length)
                .put(THREE_CYCLE_HEADER, 0, payloadStart).put(replacement)
                .put(THREE_CYCLE_HEADER, suffixStart, THREE_CYCLE_HEADER.length - suffixStart)
                .putInt(offset + 12, replacement.length).array();
        IdpvoCodec.recover(insert(png, PNG_IHDR_END, privateChunk(modified)));
    }

    private static byte[] compress(byte[] raw, boolean dictionary) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        Deflater deflater = new Deflater();
        try {
            if (dictionary) {
                deflater.setDictionary(bytes(0, 42, 0, 42));
            }
            try (DeflaterOutputStream compressed = new DeflaterOutputStream(bytes, deflater)) {
                compressed.write(raw);
            }
        } finally {
            deflater.end();
        }
        return bytes.toByteArray();
    }

    private static void assertRecovery(byte[] marked, byte[] original, int width, int height, byte[] payload)
            throws IOException {
        IdpvoCodec.Recovered recovered = IdpvoCodec.recover(marked);
        assertBytes(original, samples(recovered.image(), width, height), "Recovery original samples");
        assertBytes(payload, recovered.payload(), "Recovery user payload");
        assertBytes(payload, IdpvoCodec.extract(marked), "Extraction user payload");
    }

    private static byte[] cold(byte[] samples, byte[] header) throws IOException {
        return insert(png(samples, 3, 3), PNG_IHDR_END, privateChunk(header));
    }

    static byte[] coldThreeCyclePng() throws IOException {
        return cold(THREE_CYCLE_MARKED, THREE_CYCLE_HEADER);
    }

    private static ByteBuffer readPrivateData(byte[] png) {
        ByteBuffer header = ByteBuffer.wrap(png);
        int length = header.getInt(PNG_IHDR_END);
        check(header.getInt(PNG_IHDR_END + 4) == IDPV, "idPV immediately follows IHDR");
        return ByteBuffer.wrap(Arrays.copyOfRange(png, PNG_IHDR_END + 8, PNG_IHDR_END + 8 + length));
    }

    private static byte[] privateChunk(byte[] body) {
        return chunk(IDPV, body);
    }

    private static byte[] chunk(int name, byte[] body) {
        ByteBuffer encoded = ByteBuffer.allocate(PNG_FRAME_BYTES + body.length)
                .putInt(body.length).putInt(name).put(body);
        CRC32 crc = new CRC32();
        crc.update(encoded.array(), 4, 4 + body.length);
        return encoded.putInt((int) crc.getValue()).array();
    }

    private static byte[] insert(byte[] data, int offset, byte[] addition) {
        return ByteBuffer.allocate(data.length + addition.length).put(data, 0, offset).put(addition)
                .put(data, offset, data.length - offset).array();
    }

    static byte[] png(byte[] values, int width, int height) throws IOException {
        BufferedImage image = new BufferedImage(width, height, BufferedImage.TYPE_BYTE_GRAY);
        image.getRaster().setDataElements(0, 0, width, height, values);
        return encodePng(image);
    }

    private static byte[] encodePng(BufferedImage image) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (MemoryCacheImageOutputStream stream = new MemoryCacheImageOutputStream(bytes)) {
            check(ImageIO.write(image, "png", stream), "JDK PNG writer is available");
        }
        return bytes.toByteArray();
    }

    static byte[] samples(byte[] png, int width, int height) throws IOException {
        ImageReader reader = ImageIO.getImageReadersByFormatName("png").next();
        try (MemoryCacheImageInputStream stream =
                new MemoryCacheImageInputStream(new ByteArrayInputStream(png))) {
            reader.setInput(stream);
            BufferedImage image = reader.read(0);
            check(image != null && image.getWidth() == width && image.getHeight() == height,
                    "JDK PNG reader returns the exact dimensions");
            byte[] result = new byte[width * height];
            for (int row = 0; row < height; row++) {
                for (int column = 0; column < width; column++) {
                    result[row * width + column] = (byte) image.getRaster().getSample(column, row, 0);
                }
            }
            return result;
        } finally {
            reader.dispose();
        }
    }

    private static BitSet flags(int... indexes) {
        BitSet flags = new BitSet();
        for (int index : indexes) {
            flags.set(index);
        }
        return flags;
    }

    private static byte[] bytes(int... values) {
        byte[] bytes = new byte[values.length];
        for (int i = 0; i < values.length; i++) {
            bytes[i] = (byte) values[i];
        }
        return bytes;
    }

    private static void assertBytes(byte[] expected, byte[] actual, String label) {
        check(Arrays.equals(expected, actual), label);
    }

    private static void check(boolean condition, String label) {
        if (!condition) {
            throw new AssertionError(label);
        }
    }

    private static void rejects(String name, IoOperation operation) throws IOException {
        try {
            operation.run();
        } catch (IOException expected) {
            return;
        }
        throw new AssertionError("Expected rejection for " + name);
    }

    @FunctionalInterface
    private interface IoOperation {
        void run() throws IOException;
    }
}
