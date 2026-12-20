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

import java.io.IOException;
import java.util.Arrays;

/**
 * Applies the published SEL-32 sample transforms, causal selection and forward replay.
 * Reserved rows hold the ZeroEcho transport and lie outside the prediction region.
 * Pixel and payload arrays belong to their callers. Embedding and recovery return new arrays.
 */
final class Sel32Engine {
    /* package */ static final int SELECTED = 0;
    /* package */ static final int FIXED = 1;
    /* package */ static final int TILE_SIZE = 32;
    /* package */ static final int MAP_BYTES_PER_TILE = TILE_SIZE * TILE_SIZE / Byte.SIZE;

    private static final int MAX_THRESHOLD = 6;
    private static final int MAX_COMPLEXITY = 5 * 255;
    private static final int PERCENTILE_COUNT = 10;

    private Sel32Engine() {
    }

    /* package */ record Attempt(byte[] marked, byte[] map, int tiles, long activeDistortion) {
    }

    /* package */ record Recovery(byte[] cover, byte[] payload) {
    }

    /* package */ record CapacityBounds(int[][] zeros, int[][] ones, int[][] either) {
        /* package */ boolean canFit(int activeRows, int threshold, int requiredBits, int requiredOnes) {
            return requiredBits <= either[threshold][activeRows]
                    && requiredOnes <= ones[threshold][activeRows]
                    && requiredBits - requiredOnes <= zeros[threshold][activeRows];
        }
    }

    /* package */ static int predict(byte[] cover, int width, int row, int column, int predictor) {
        Neighbours neighbours = new Neighbours();
        neighbours.read(cover, width, row, column);
        return neighbours.predict(predictor);
    }

    /* package */ static int[] cutoffs(byte[] cover, int width, int activeHeight) {
        int[] histogram = new int[MAX_COMPLEXITY + 1];
        Neighbours neighbours = new Neighbours();
        for (int row = 1; row < activeHeight; row++) {
            for (int column = 1; column < width; column++) {
                neighbours.read(cover, width, row, column);
                histogram[neighbours.complexity()]++;
            }
        }

        int population = (activeHeight - 1) * (width - 1);
        int[] thresholds = new int[PERCENTILE_COUNT];
        int cutoff = 0;
        int cumulative = histogram[cutoff];
        for (int percentile = 1; percentile <= PERCENTILE_COUNT; percentile++) {
            int rank = (percentile * population + PERCENTILE_COUNT - 1) / PERCENTILE_COUNT;
            while (cumulative < rank) {
                cumulative += histogram[++cutoff];
            }
            thresholds[percentile - 1] = cutoff;
        }
        return thresholds;
    }

    /* package */ static CapacityBounds capacityBounds(byte[] cover, int width, int height, int predictor) {
        int thresholds = MAX_THRESHOLD + 1;
        int[][] zeros = new int[thresholds][height + 1];
        int[][] ones = new int[thresholds][height + 1];
        int[][] either = new int[thresholds][height + 1];
        Neighbours neighbours = new Neighbours();
        int[] rowZeros = new int[thresholds];
        int[] rowOnes = new int[thresholds];
        int[] rowEither = new int[thresholds];
        for (int row = 1; row < height; row++) {
            Arrays.fill(rowZeros, 0);
            Arrays.fill(rowOnes, 0);
            Arrays.fill(rowEither, 0);
            for (int column = 1; column < width; column++) {
                neighbours.read(cover, width, row, column);
                int sample = cover[row * width + column] & 0xFF;
                int error = sample - neighbours.predict(predictor);
                int magnitude = Math.abs(error);
                if (magnitude > MAX_THRESHOLD) {
                    continue;
                }
                int expanded = sample + error;
                if (inSampleRange(expanded)) {
                    rowZeros[magnitude]++;
                }
                if (inSampleRange(expanded + 1)) {
                    rowOnes[magnitude]++;
                }
                if (expanded >= -1 && expanded <= 255) {
                    rowEither[magnitude]++;
                }
            }

            // Cropping the bottom leaves every retained prediction context unchanged.
            addRowBounds(zeros, rowZeros, row);
            addRowBounds(ones, rowOnes, row);
            addRowBounds(either, rowEither, row);
        }
        return new CapacityBounds(zeros, ones, either);
    }

    private static void addRowBounds(int[][] prefix, int[] rowCounts, int row) {
        int cumulative = 0;
        for (int threshold = 0; threshold <= MAX_THRESHOLD; threshold++) {
            cumulative += rowCounts[threshold];
            prefix[threshold][row + 1] = prefix[threshold][row] + cumulative;
        }
    }

    /* package */ static Attempt attempt(byte[] cover, int width, int height, int reservedRows, int mode, int predictor,
                           int threshold, int tau, byte[] payload) {
        if (!validParameters(cover, width, height, reservedRows, mode, predictor, threshold, tau)) {
            throw new IllegalArgumentException("Invalid SEL-32 embedding configuration");
        }
        int activeHeight = height - reservedRows;
        if (!withinAbsoluteCapacity(width, activeHeight, reservedRows, payload.length)) {
            return null;
        }

        int payloadBits = payload.length * Byte.SIZE;
        int streamBits = payloadBits + reservedRows * width;
        byte[] marked = cover.clone();
        byte[] flags = new byte[tileCount(width, activeHeight) * MAP_BYTES_PER_TILE];
        TileScan scan = new TileScan(width, activeHeight, flags.length / MAP_BYTES_PER_TILE);
        Neighbours neighbours = new Neighbours();
        int consumed = 0;
        long distortion = 0;
        while (scan.next()) {
            neighbours.read(cover, width, scan.row, scan.column);
            if (mode == SELECTED && neighbours.complexity() > tau) {
                continue;
            }
            int offset = scan.sampleIndex();
            int sample = cover[offset] & 0xFF;
            int error = sample - neighbours.predict(predictor);
            boolean expands = Math.abs(error) <= threshold;
            int mark = expands
                    ? sample + error + streamBit(cover, payload, width, height, consumed, payloadBits)
                    : sample + Integer.signum(error) * (threshold + 1);
            if (!inSampleRange(mark)) {
                setBit(flags, scan.flagIndex());
                continue;
            }
            marked[offset] = (byte) mark;
            int difference = mark - sample;
            distortion += difference * difference;
            if (expands && ++consumed == streamBits) {
                int tiles = scan.tile + 1;
                return new Attempt(marked, Arrays.copyOf(flags, tiles * MAP_BYTES_PER_TILE), tiles, distortion);
            }
        }
        return null;
    }

    // The frame parameters are also used independently by the package-level conformance tests.
    @SuppressWarnings("PMD.ExcessiveParameterList")
    /* package */ static Recovery recover(byte[] marked, int width, int height, int reservedRows, int mode, int predictor,
                            int threshold, int tau, int payloadLength, byte[] map, int tiles) throws IOException {
        int activeHeight = height - reservedRows;
        if (!validParameters(marked, width, height, reservedRows, mode, predictor, threshold, tau)
                || !withinAbsoluteCapacity(width, activeHeight, reservedRows, payloadLength)
                || !validMap(map, tiles, width, activeHeight)) {
            throw new IOException("Invalid SEL-32 recovery dimensions, bit count or flag plane");
        }

        byte[] cover = marked.clone();
        byte[] payload = new byte[payloadLength];
        int payloadBits = payloadLength * Byte.SIZE;
        int streamBits = payloadBits + reservedRows * width;
        int consumed = 0;
        TileScan scan = new TileScan(width, activeHeight, tiles);
        Neighbours neighbours = new Neighbours();
        while (scan.next()) {
            neighbours.read(cover, width, scan.row, scan.column);
            if ((mode == SELECTED && neighbours.complexity() > tau) || bit(map, scan.flagIndex()) != 0) {
                continue;
            }
            int offset = scan.sampleIndex();
            int prediction = neighbours.predict(predictor);
            int markedError = (marked[offset] & 0xFF) - prediction;
            if (markedError == -2 * threshold - 1) {
                throw new IOException("Unreachable SEL-32 prediction error");
            }
            boolean expanded = markedError >= -2 * threshold && markedError <= 2 * threshold + 1;
            int originalError = expanded ? Math.floorDiv(markedError, 2)
                    : markedError - Integer.signum(markedError) * (threshold + 1);
            cover[offset] = restoredSample(prediction + originalError);
            if (!expanded) {
                continue;
            }
            restoreBit(cover, payload, width, height, consumed, payloadBits, markedError & 1);
            consumed++;
            if (consumed == streamBits) {
                if (scan.tile + 1 != tiles) {
                    throw new IOException("SEL-32 payload ended before the advertised tile");
                }
                Attempt replay = attempt(cover, width, height, reservedRows, mode, predictor, threshold, tau, payload);
                validateReplay(marked, map, tiles, activeHeight * width, replay);
                return new Recovery(cover, payload);
            }
        }
        throw new IOException("SEL-32 carrier ended before the required bits were recovered");
    }

    private static byte restoredSample(int sample) throws IOException {
        if (!inSampleRange(sample)) {
            throw new IOException("SEL-32 restored sample is out of range");
        }
        return (byte) sample;
    }

    private static boolean validMap(byte[] map, int tiles, int width, int activeHeight) {
        return tiles >= 1 && tiles <= tileCount(width, activeHeight) && map != null
                && map.length == tiles * MAP_BYTES_PER_TILE;
    }

    private static void validateReplay(byte[] marked, byte[] map, int tiles, int activeSamples, Attempt replay)
            throws IOException {
        // Check flags on excluded and post-stop positions as well as modified samples.
        if (replay == null || replay.tiles() != tiles || !Arrays.equals(map, replay.map())
                || !Arrays.equals(marked, 0, activeSamples, replay.marked(), 0, activeSamples)) {
            throw new IOException("Inconsistent SEL-32 carrier or overflow flags");
        }
    }

    private static boolean validParameters(byte[] samples, int width, int height, int reservedRows, int mode,
                                           int predictor, int threshold, int tau) {
        return Sel32Png.dimensionsSupported(width, height)
                && samples != null && samples.length == width * height
                && reservedRows > 0 && reservedRows <= height - Sel32Png.MIN_DIMENSION
                && (mode == SELECTED || mode == FIXED) && predictor >= 0 && predictor <= 9
                && threshold >= 0 && threshold <= MAX_THRESHOLD
                && tau >= 0 && (mode == FIXED ? tau == 0 : tau <= MAX_COMPLEXITY);
    }

    private static boolean withinAbsoluteCapacity(int width, int activeHeight, int reservedRows, int payloadLength) {
        return payloadLength >= 0
                && (long) payloadLength * Byte.SIZE + reservedRows * width <= (width - 1) * (activeHeight - 1);
    }

    private static int streamBit(byte[] cover, byte[] payload, int width, int height, int index, int payloadBits) {
        if (index < payloadBits) {
            return bit(payload, index);
        }
        return cover[Sel32Transport.reservedIndex(index - payloadBits, width, height)] & 1;
    }

    private static void restoreBit(byte[] cover, byte[] payload, int width, int height, int index, int payloadBits,
                                   int value) {
        if (index < payloadBits) {
            if (value != 0) {
                setBit(payload, index);
            }
        } else {
            int offset = Sel32Transport.reservedIndex(index - payloadBits, width, height);
            cover[offset] = (byte) ((cover[offset] & 0xFE) | value);
        }
    }

    private static int bit(byte[] bytes, int index) {
        return (bytes[index / Byte.SIZE] >>> (7 - index % Byte.SIZE)) & 1;
    }

    private static void setBit(byte[] bytes, int index) {
        bytes[index / Byte.SIZE] |= (byte) (0x80 >>> (index % Byte.SIZE));
    }

    private static boolean inSampleRange(int value) {
        return value >= 0 && value <= 255;
    }

    private static int tileCount(int width, int height) {
        return tilesAlong(width) * tilesAlong(height);
    }

    private static int tilesAlong(int samples) {
        return (samples + TILE_SIZE - 1) / TILE_SIZE;
    }

    /** Traverses the causal sample positions of each active tile in order. */
    private static final class TileScan {
        private final int width;
        private final int height;
        private final int tilesAcross;
        private final int tileLimit;
        private int tile = -1;
        private int column;
        private int row;
        private int tileLeft;
        private int tileTop;
        private int firstColumn;
        private int right;
        private int bottom;

        /* package */ TileScan(int width, int height, int tileLimit) {
            this.width = width;
            this.height = height;
            this.tilesAcross = tilesAlong(width);
            this.tileLimit = tileLimit;
        }

        /* package */ boolean next() {
            if (tile >= 0) {
                column++;
                if (column < right) {
                    return true;
                }
                row++;
                if (row < bottom) {
                    column = firstColumn;
                    return true;
                }
            }
            tile++;
            if (tile >= tileLimit) {
                return false;
            }
            tileLeft = tile % tilesAcross * TILE_SIZE;
            tileTop = tile / tilesAcross * TILE_SIZE;
            firstColumn = Math.max(1, tileLeft);
            right = Math.min(width, tileLeft + TILE_SIZE);
            bottom = Math.min(height, tileTop + TILE_SIZE);
            column = firstColumn;
            row = Math.max(1, tileTop);
            return true;
        }

        /* package */ int sampleIndex() {
            return row * width + column;
        }

        /* package */ int flagIndex() {
            return tile * TILE_SIZE * TILE_SIZE + (row - tileTop) * TILE_SIZE + column - tileLeft;
        }
    }

    /** Reuses the causal prediction context of a sample without allocation per sample. */
    private static final class Neighbours {
        private static final int GAP_STRONG = 80;
        private static final int GAP_MEDIUM = 32;
        private static final int GAP_WEAK = 8;

        private int west;
        private int north;
        private int northWest;
        private int westWest;
        private int northNorth;
        private int northWestWest;
        private int northEast;
        private int northNorthEast;

        /* package */ void read(byte[] samples, int width, int row, int column) {
            int westWestColumn = Math.max(0, column - 2);
            int northRow = row - 1;
            int northNorthRow = Math.max(0, row - 2);
            int eastColumn = Math.min(width - 1, column + 1);
            int tileTop = row / TILE_SIZE * TILE_SIZE;
            int tileRight = (column / TILE_SIZE + 1) * TILE_SIZE;

            west = samples[row * width + column - 1] & 0xFF;
            north = samples[northRow * width + column] & 0xFF;
            northWest = samples[northRow * width + column - 1] & 0xFF;
            westWest = samples[row * width + westWestColumn] & 0xFF;
            northNorth = samples[northNorthRow * width + column] & 0xFF;
            northWestWest = samples[northRow * width + westWestColumn] & 0xFF;
            northEast = northRow >= tileTop && eastColumn >= tileRight
                    ? north : samples[northRow * width + eastColumn] & 0xFF;
            northNorthEast = northNorthRow >= tileTop && eastColumn >= tileRight
                    ? north : samples[northNorthRow * width + eastColumn] & 0xFF;
        }

        /* package */ int complexity() {
            return Math.abs(west - northWest) + Math.abs(northWest - north) + Math.abs(west - westWest)
                    + Math.abs(north - northNorth) + Math.abs(northWest - northWestWest);
        }

        /* package */ int predict(int predictor) {
            return switch (predictor) {
                case 0 -> median(west, north, west + north - northWest);
                case 1 -> (west + north) / 2;
                case 2 -> west + north - northWest;
                case 3 -> west;
                case 4 -> north;
                case 5 -> median(west, north, northWest);
                case 6 -> gap();
                case 7 -> west + Math.floorDiv(north - northWest, 2);
                case 8 -> north + Math.floorDiv(west - northWest, 2);
                case 9 -> (north + northEast) / 2;
                default -> throw new IllegalArgumentException("Unknown SEL-32 predictor");
            };
        }

        private static int median(int left, int centre, int right) {
            return Math.max(Math.min(left, centre), Math.min(Math.max(left, centre), right));
        }

        private int gap() {
            int horizontal = Math.abs(west - westWest) + Math.abs(north - northWest) + Math.abs(northEast - north);
            int vertical = Math.abs(west - northWest) + Math.abs(north - northNorth)
                    + Math.abs(northEast - northNorthEast);
            int difference = vertical - horizontal;
            if (difference > GAP_STRONG) {
                return west;
            }
            if (difference < -GAP_STRONG) {
                return north;
            }

            // CALIC's interim values are exact quarters. Blend in that scale to floor only once.
            int quarters = 2 * (west + north) + northEast - northWest;
            int predicted;
            if (difference > GAP_MEDIUM) {
                predicted = Math.floorDiv(quarters + 4 * west, 8);
            } else if (difference > GAP_WEAK) {
                predicted = Math.floorDiv(3 * quarters + 4 * west, 16);
            } else if (difference < -GAP_MEDIUM) {
                predicted = Math.floorDiv(quarters + 4 * north, 8);
            } else if (difference < -GAP_WEAK) {
                predicted = Math.floorDiv(3 * quarters + 4 * north, 16);
            } else {
                predicted = Math.floorDiv(quarters, 4);
            }
            return Math.clamp(predicted, 0, 255);
        }
    }
}
