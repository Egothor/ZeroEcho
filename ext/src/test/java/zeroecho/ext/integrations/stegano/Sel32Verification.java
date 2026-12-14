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
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.zip.CRC32;
import java.util.zip.Deflater;
import javax.imageio.ImageIO;

/** Executes the independent, deterministic Q53 vectors against the SEL-32 implementation. */
public final class Sel32Verification {
    private static final HexFormat HEX = HexFormat.of();
    static final int WIDTH = 49;
    static final int HEIGHT = 18;
    private static final byte[] HEADER = HEX.parseHex("5a5333320100040101d2000800000003000000100000000200000000");
    private static final byte[] MAP = HEX.parseHex("789c63606060706018b9000040000041");
    private static final byte[] PAYLOAD = HEX.parseHex("a500ff");
    private static final String ORIGINAL_HASH = "ad79540a6322dc8b4a5e39471be5aa472f50cf7e296c5b3f80ab2f149620dfc1";
    private static final String MARKED_HASH = "81e0cd01930729f7a415b19f70c8d13ae664f508018477be6e913702257e87a4";

    private Sel32Verification() {
    }

    /**
     * Runs the carrier-first, arithmetic, capacity and malformed-input cases.
     *
     * @param args unused command-line arguments
     * @throws Exception if a required image or compression facility fails
     */
    public static void main(String[] args) throws Exception {
        knownAnswer();
        predictorsAndSelection();
        arithmeticDomains();
        capacity();
        malformed();
    }

    static void knownAnswer() throws Exception {
        Fixture fixture = coldFixture();
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        require(ORIGINAL_HASH.equals(HEX.formatHex(sha256.digest(fixture.original()))), "cold original digest");
        require(MARKED_HASH.equals(HEX.formatHex(sha256.digest(fixture.marked()))), "cold marked digest");
        long error = 0;
        for (int i = 0; i < fixture.marked().length; i++) {
            int delta = Byte.toUnsignedInt(fixture.marked()[i]) - Byte.toUnsignedInt(fixture.original()[i]);
            error += (long) delta * delta;
        }
        require(error == 211, "cold fixture SSE");
        Sel32Codec.Recovered recovered = Sel32Codec.recover(png(WIDTH, HEIGHT, fixture.marked()));
        require(Arrays.equals(recovered.payload(), PAYLOAD), "cold selector payload");
        require(Arrays.equals(samples(recovered.image(), WIDTH, HEIGHT), fixture.original()), "cold selector samples");

        byte[] fallback = HEADER.clone();
        fallback[5] = 1;
        fallback[8] = 0;
        fallback[9] = 0;
        recovered = Sel32Codec.recover(withSide(fixture.marked(), WIDTH, HEIGHT, fallback, MAP));
        require(Arrays.equals(recovered.payload(), PAYLOAD), "cold fallback payload");
        require(Arrays.equals(samples(recovered.image(), WIDTH, HEIGHT), fixture.original()), "cold fallback samples");
        System.out.println("knownAnswer ...A5 00 FF, 882 exact samples in both modes, SSE 211 ...ok");
    }

    static Fixture coldFixture() {
        byte[] original = new byte[WIDTH * HEIGHT];
        Arrays.fill(original, (byte) 100);
        int[] firstRow = {255, 101, 101, 96, 104};
        for (int i = 0; i < firstRow.length; i++) {
            original[i + 1] = (byte) firstRow[i];
        }
        original[WIDTH + 1] = (byte) 255;
        for (int y = 2; y <= 9; y++) {
            original[y * WIDTH + 1] = (byte) 248;
        }
        for (int i = 0; i < 392; i++) {
            original[bottomPosition(WIDTH, HEIGHT, i)] = (byte) (i % 5 == 0 ? 151 : 150);
        }
        byte[] marked = original.clone();
        int[] exclusions = {WIDTH + 1, WIDTH + 4, WIDTH + 5, 2 * WIDTH + 1};
        int[] excludedValues = {255, 102, 98, 246};
        for (int i = 0; i < exclusions.length; i++) {
            marked[exclusions[i]] = (byte) excludedValues[i];
        }
        int cursor = 0;
        int stop = -1;
        for (int firstColumn : new int[]{1, 32}) {
            int afterColumn = firstColumn == 1 ? 32 : 49;
            for (int y = 1; y <= 9; y++) {
                for (int x = firstColumn; x < afterColumn && cursor < 416; x++) {
                    int position = y * WIDTH + x;
                    if (Arrays.binarySearch(exclusions, position) >= 0) {
                        continue;
                    }
                    int bit = cursor < 24 ? bit(PAYLOAD, cursor) : (cursor - 24) % 5 == 0 ? 1 : 0;
                    int delta = position == WIDTH + 2 || position == WIDTH + 3 ? -1 : 0;
                    marked[position] = (byte) (original[position] + delta + bit);
                    cursor++;
                    stop = position;
                }
            }
        }
        require(cursor == 416 && stop == 9 * WIDTH + 36, "cold stop position");
        sideBits(marked, WIDTH, HEIGHT, HEADER, MAP);
        return new Fixture(original, marked);
    }

    static void predictorsAndSelection() {
        byte[] context = context(5, 2, 2, 4, 9, 14, 7, 10, 11, 20);
        int[] predictions = {4, 6, -1, 4, 9, 9, 5, 1, 4, 10};
        for (int id = 0; id < predictions.length; id++) {
            require(Sel32Engine.predict(context, 5, 2, 2, id) == predictions[id], "predictor " + id);
        }
        int[] gradients = {-81, -80, -33, -32, -9, -8, 0, 8, 9, 32, 33, 80, 81};
        int[] gaps = {80, 72, 72, 68, 68, 65, 65, 65, 58, 58, 52, 52, 40};
        for (int i = 0; i < gradients.length; i++) {
            int d = gradients[i];
            context = context(5, 2, 2, 40, 80, 60, 40 + Math.max(-d, 0), 80 + Math.max(d, 0), 80, 80);
            require(Sel32Engine.predict(context, 5, 2, 2, 6) == gaps[i], "GAP gradient " + d);
        }
        require(Sel32Engine.predict(context(5, 2, 2, 0, 0, 255, 0, 0, 0, 0), 5, 2, 2, 6) == 0,
                "GAP clip low");
        require(Sel32Engine.predict(context(5, 2, 2, 255, 255, 0, 255, 255, 255, 255), 5, 2, 2, 6) == 255,
                "GAP clip high");
        require(Sel32Engine.predict(context(33, 2, 31, 40, 80, 60, 40, 80, 255, 0), 33, 2, 31, 6) == 65,
                "GAP later-tile substitution");
        require(Sel32Engine.predict(context(32, 2, 31, 40, 80, 60, 40, 56, 80, 56), 32, 2, 31, 6) == 52,
                "GAP outside-image clamping");
        byte[] quantileFixture = {100, 100, 100, 100, 100, 100, 101, 100, 100};
        require(Arrays.equals(Sel32Engine.cutoffs(quantileFixture, 3, 3), new int[]{0, 0, 0, 0, 0, 1, 1, 1, 1, 1}),
                "nearest-rank quantiles");
        System.out.println("predictorsAndSelection ...10 predictors, 17 GAP cases, 10 quantiles ...ok");
    }

    private static byte[] context(int width, int row, int column, int west, int north, int northwest,
                                  int westwest, int northnorth, int northeast, int northnortheast) {
        byte[] samples = new byte[width * (row + 1)];
        int east = Math.min(column + 1, width - 1);
        samples[row * width + column - 1] = (byte) west;
        samples[(row - 1) * width + column - 1] = (byte) northwest;
        samples[row * width + column - 2] = (byte) westwest;
        samples[(row - 1) * width + east] = (byte) northeast;
        samples[(row - 2) * width + east] = (byte) northnortheast;
        samples[(row - 1) * width + column] = (byte) north;
        samples[(row - 2) * width + column] = (byte) northnorth;
        return samples;
    }

    static void arithmeticDomains() throws IOException {
        int mappings = 0;
        for (int threshold = 0; threshold <= 6; threshold++) {
            boolean[] occupied = new boolean[529];
            for (int error = -255; error <= 255; error++) {
                int count = Math.abs(error) <= threshold ? 2 : 1;
                for (int b = 0; b < count; b++) {
                    int marked = count == 2 ? 2 * error + b : error + Integer.signum(error) * (threshold + 1);
                    int index = marked + 264;
                    require(!occupied[index], "overlapping transformed residuals");
                    occupied[index] = true;
                    int unshifted = Integer.signum(marked) * (Math.abs(marked) - threshold - 1);
                    int inverse = count == 2 ? (marked - Math.floorMod(marked, 2)) / 2 : unshifted;
                    require(inverse == error && (count == 1 || Math.floorMod(marked, 2) == b), "oracle inverse");
                    int prediction = error >= 0 ? 0 : 255;
                    checkEngineResidual(4, prediction, prediction + error, threshold, b, prediction + marked);
                    mappings++;
                }
            }
            require(!occupied[264 - 2 * threshold - 1], "unreachable residual occupied");
        }
        require(mappings == 3626, "oracle mapping count");
        checkEngineResidual(2, -255, 1, 1, 0, 3);
        checkEngineResidual(2, 510, 0, 1, 0, -2);
        checkEngineResidual(4, 255, 255, 0, 1, 256);
        System.out.println("arithmeticDomains ...3626 checked mappings and 3 additional range cases ...ok");
    }

    private static void checkEngineResidual(int predictor, int prediction, int original, int threshold,
                                            int nextBit, int wouldMark) throws IOException {
        int width = 13;
        int height = 4;
        byte[] cover = new byte[width * height];
        Arrays.fill(cover, (byte) 128);
        cover[1] = (byte) Math.clamp(prediction, 0, 255);
        cover[width + 1] = (byte) original;
        cover[2 * width + 1] = (byte) original;
        if (prediction < 0) {
            cover[0] = (byte) 255;
            cover[width] = 0;
        } else if (prediction > 255) {
            cover[0] = 0;
            cover[width] = (byte) 255;
        }
        byte[] payload = {(byte) (nextBit << 7)};
        Sel32Engine.Attempt encoded = Sel32Engine.attempt(cover, width, height, 1, 1, predictor, threshold, 0, payload);
        require(encoded != null, "residual case has sufficient capacity");
        boolean overflow = wouldMark < 0 || wouldMark > 255;
        require(Byte.toUnsignedInt(encoded.marked()[width + 1]) == (overflow ? original : wouldMark),
                "engine marked residual");
        require(((encoded.map()[4] & 0x40) != 0) == overflow, "engine overflow flag");
        Sel32Engine.Recovery restored = Sel32Engine.recover(encoded.marked(), width, height, 1, 1, predictor, threshold,
                0, payload.length, encoded.map(), encoded.tiles());
        require(Arrays.equals(restored.cover(), cover) && Arrays.equals(restored.payload(), payload),
                "engine inverse of the residual case");
    }

    static void capacity() throws IOException {
        byte[] original = new byte[64 * 14];
        Arrays.fill(original, (byte) 128);
        byte[] cover = png(64, 14, original);
        byte[] limit = new byte[23];
        for (int i = 0; i < limit.length; i++) {
            limit[i] = (byte) i;
        }
        for (byte[] payload : new byte[][]{new byte[0], limit}) {
            Sel32Codec.Marked marked = Sel32Codec.embed(cover, payload);
            require(marked.reservedRows() == 5 && marked.tiles() == 2, "flat capacity accounting");
            require(marked.mode() == 0 && marked.predictor() == 0 && marked.threshold() == 0 && marked.tau() == 0,
                    "flat expected configuration");
            if (payload.length == limit.length) {
                require(marked.sideBytes() == 40 && marked.distortion() == 96, "flat known side overhead and SSE");
            }
            Sel32Codec.Recovered restored = Sel32Codec.recover(marked.png());
            require(Arrays.equals(restored.payload(), payload), "flat capacity payload");
            require(Arrays.equals(samples(restored.image(), 64, 14), original), "flat capacity samples");
        }
        mustFail("one byte above capacity", () -> Sel32Codec.embed(cover, new byte[24]));
        System.out.println("capacity ...0 and 23 bytes restored; 24 bytes rejected ...ok");
    }

    static void malformed() throws IOException {
        Fixture fixture = coldFixture();
        byte[] valid = png(WIDTH, HEIGHT, fixture.marked());
        byte[] badCrc = valid.clone();
        badCrc[29] ^= 1;
        byte[] badChunkLength = valid.clone();
        ByteBuffer.wrap(badChunkLength).putInt(33, Integer.MAX_VALUE);
        byte[][] badProfiles = {
            Arrays.copyOf(valid, valid.length - 1), badCrc, badChunkLength,
            png(1, HEIGHT, new byte[HEIGHT]), png(1025, HEIGHT, new byte[1025 * HEIGHT]),
            png(new BufferedImage(WIDTH, HEIGHT, BufferedImage.TYPE_USHORT_GRAY)),
            png(new BufferedImage(WIDTH, HEIGHT, BufferedImage.TYPE_INT_RGB)),
            withTransparency(valid), Arrays.copyOf(valid, 8 * 1024 * 1024 + 1)
        };
        for (int i = 0; i < badProfiles.length; i++) {
            byte[] candidate = badProfiles[i];
            mustFail("PNG profile " + i, () -> Sel32Codec.embed(candidate, new byte[0]));
        }
        reject("carrier too small for header", png(2, 2, new byte[4]));

        int[][] changedFields = {
            {0, 0}, {4, 2}, {5, 2}, {6, 10}, {7, 7}, {8, 4, 9, 252}, {5, 1},
            {11, 0}, {11, 17}, {27, 1}, {23, 0}, {23, 3}, {12, 255, 13, 255, 14, 255, 15, 255},
            {19, 255}
        };
        for (int i = 0; i < changedFields.length; i++) {
            byte[] changedHeader = HEADER.clone();
            int[] edits = changedFields[i];
            for (int j = 0; j < edits.length; j += 2) {
                changedHeader[edits[j]] = (byte) edits[j + 1];
            }
            reject("header field " + i, withSide(fixture.marked(), WIDTH, HEIGHT, changedHeader, MAP));
        }

        byte[] raw = new byte[256];
        raw[4] = 0x40;
        byte[] corruptedMap = MAP.clone();
        corruptedMap[corruptedMap.length - 1] ^= 1;
        byte[] corruptedFormat = MAP.clone();
        corruptedFormat[0] = 0;
        byte[][] badMaps = {corruptedFormat, corruptedMap, Arrays.copyOf(MAP, MAP.length - 1),
            Arrays.copyOf(MAP, MAP.length + 1), deflate(Arrays.copyOf(raw, 255), false),
            deflate(Arrays.copyOf(raw, 257), false), deflate(raw, true)};
        for (int i = 0; i < badMaps.length; i++) {
            reject("zlib map " + i, withNewMap(fixture, HEADER.clone(), badMaps[i]));
        }
        byte[] bigHeader = HEADER.clone();
        ByteBuffer.wrap(bigHeader).putShort(10, (short) 2).putInt(12, 0).putInt(20, 1024);
        byte[] hugeMap = deflate(new byte[131073], false);
        ByteBuffer.wrap(bigHeader).putInt(16, hugeMap.length);
        reject("overlong maximum map", withSide(new byte[1024 * 1024], 1024, 1024, bigHeader, hugeMap));

        for (int position : new int[]{0, 1024 + 17, 1024 + 9 * 32 + 5, 32 + 6}) {
            byte[] invalidFlags = raw.clone();
            invalidFlags[position / 8] |= (byte) (0x80 >>> (position % 8));
            reject("impermissible flag " + position, withNewMap(fixture, HEADER.clone(), deflate(invalidFlags, false)));
        }
        byte[] shortHeader = HEADER.clone();
        shortHeader[23] = 1;
        reject("stop with insufficient tiles", withNewMap(fixture, shortHeader, deflate(Arrays.copyOf(raw, 128), false)));
        byte[] corrupt = fixture.marked().clone();
        corrupt[WIDTH + 2] = 98;
        reject("unreachable marked residual", png(WIDTH, HEIGHT, corrupt));
        corrupt = fixture.marked().clone();
        corrupt[bottomPosition(WIDTH, HEIGHT, 352)] ^= 1;
        reject("unused reserved sample differs from backup", png(WIDTH, HEIGHT, corrupt));
        System.out.println("malformed ...PNG, metadata, overflow maps, false flag, stop and untouched suffix ...ok");
    }

    private static byte[] withTransparency(byte[] image) {
        byte[] transparency = {'t', 'R', 'N', 'S', 0, 0};
        CRC32 crc = new CRC32();
        crc.update(transparency);
        return ByteBuffer.allocate(image.length + 14).put(image, 0, 33).putInt(2).put(transparency)
                .putInt((int) crc.getValue()).put(image, 33, image.length - 33).array();
    }

    private static byte[] withNewMap(Fixture fixture, byte[] header, byte[] map) throws IOException {
        require(header.length + map.length <= 49, "mutated map fits the fixture reservation");
        ByteBuffer.wrap(header).putInt(16, map.length);
        byte[] marked = fixture.marked().clone();
        System.arraycopy(fixture.original(), 10 * WIDTH, marked, 10 * WIDTH, 8 * WIDTH);
        sideBits(marked, WIDTH, HEIGHT, header, map);
        return png(WIDTH, HEIGHT, marked);
    }

    private static byte[] withSide(byte[] samples, int width, int height, byte[] header, byte[] map) throws IOException {
        byte[] marked = samples.clone();
        sideBits(marked, width, height, header, map);
        return png(width, height, marked);
    }

    private static void sideBits(byte[] samples, int width, int height, byte[] header, byte[] map) {
        for (int i = 0; i < (header.length + map.length) * 8; i++) {
            int offset = bottomPosition(width, height, i);
            int value = i < header.length * 8 ? bit(header, i) : bit(map, i - header.length * 8);
            samples[offset] = (byte) ((samples[offset] & 0xFE) | value);
        }
    }

    private static int bottomPosition(int width, int height, int index) {
        return (height - 1 - index / width) * width + index % width;
    }

    private static int bit(byte[] bytes, int index) {
        return (bytes[index / 8] >>> (7 - index % 8)) & 1;
    }

    private static byte[] deflate(byte[] raw, boolean dictionary) {
        Deflater deflater = new Deflater();
        try {
            if (dictionary) {
                deflater.setDictionary(new byte[]{1, 2, 3, 4});
            }
            deflater.setInput(raw);
            deflater.finish();
            byte[] output = new byte[raw.length + 32];
            int length = deflater.deflate(output);
            require(deflater.finished(), "fixture zlib completion");
            return Arrays.copyOf(output, length);
        } finally {
            deflater.end();
        }
    }

    static byte[] png(int width, int height, byte[] samples) throws IOException {
        BufferedImage image = new BufferedImage(width, height, BufferedImage.TYPE_BYTE_GRAY);
        image.getRaster().setDataElements(0, 0, width, height, samples);
        return png(image);
    }

    private static byte[] png(BufferedImage image) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        require(ImageIO.write(image, "png", output), "fixture PNG writer");
        return output.toByteArray();
    }

    static byte[] samples(byte[] png, int width, int height) throws IOException {
        BufferedImage image = ImageIO.read(new ByteArrayInputStream(png));
        require(image != null && image.getWidth() == width && image.getHeight() == height, "restored image geometry");
        return (byte[]) image.getRaster().getDataElements(0, 0, width, height, null);
    }

    private static void reject(String name, byte[] png) {
        mustFail(name, () -> Sel32Codec.recover(png));
    }

    private static void mustFail(String name, IOAction action) {
        try {
            action.run();
        } catch (IOException expected) {
            return;
        }
        throw new AssertionError("Accepted " + name);
    }

    private static void require(boolean condition, String name) {
        if (!condition) {
            throw new AssertionError(name);
        }
    }

    @FunctionalInterface
    private interface IOAction {
        void run() throws IOException;
    }

    record Fixture(byte[] original, byte[] marked) {
    }
}
