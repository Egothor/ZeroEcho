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
import java.util.Comparator;

/**
 * Selects an embedding configuration and coordinates the SEL-32 engine, PNG and transport.
 * Embedding compares distortion across valid configurations after charging the reserved rows.
 * Recovery validates the carrier before returning payload bytes or a restored sample plane.
 */
final class Sel32Codec {
    private static final int PREDICTORS = 10;
    private static final int THRESHOLDS = 7;
    private static final int PERCENTILES = 10;
    private static final Comparator<Candidate> ORDER = Comparator.comparingLong(Candidate::distortion)
            .thenComparingInt(candidate -> candidate.frame().reservedRows())
            .thenComparingInt(candidate -> candidate.frame().mode())
            .thenComparingInt(candidate -> candidate.frame().predictor())
            .thenComparingInt(candidate -> candidate.frame().threshold())
            .thenComparingInt(Candidate::rank);

    /* package */ record Marked(byte[] png, int sideBytes, int reservedRows, int tiles, int mode, int predictor,
                  int threshold, int tau, long distortion) {
    }

    /* package */ record Recovered(byte[] image, byte[] payload) {
    }

    private record DecodedCover(Sel32Png.Image image, byte[] payload) {
    }

    private record Candidate(Sel32Engine.Attempt attempt, Sel32Transport.Frame frame, byte[] compressedMap,
                             int rank, long distortion) {
    }

    private record Trial(Candidate candidate, boolean exhausted) {
        private static final Trial EXHAUSTED = new Trial(null, true);
        private static final Trial SIDE_OVERFLOW = new Trial(null, false);
    }

    private Sel32Codec() {
    }

    /* package */ static Marked embed(byte[] png, byte[] payload) throws IOException {
        Sel32Png.Image cover = Sel32Png.read(png);
        if ((long) payload.length * Byte.SIZE > cover.pixels().length) {
            throw insufficient();
        }
        Search search = new Search(cover, payload);
        Candidate fixed = search.bestFixed();
        if (fixed == null) {
            throw insufficient();
        }
        Candidate winner = search.bestSelected(fixed);
        Sel32Transport.Frame frame = winner.frame();
        byte[] marked = Sel32Transport.encode(winner.attempt().marked(), cover.width(), cover.height(),
                frame, winner.compressedMap());
        byte[] markedPng = Sel32Png.write(new Sel32Png.Image(cover.width(), cover.height(), marked));
        return new Marked(markedPng, Sel32Transport.HEADER_BYTES + winner.compressedMap().length, frame.reservedRows(),
                frame.tiles(), frame.mode(), frame.predictor(), frame.threshold(), frame.tau(),
                winner.distortion());
    }

    /* package */ static Recovered recover(byte[] png) throws IOException {
        DecodedCover decoded = decode(png);
        return new Recovered(Sel32Png.write(decoded.image()), decoded.payload());
    }

    /* package */ static byte[] extract(byte[] png) throws IOException {
        return decode(png).payload();
    }

    private static DecodedCover decode(byte[] png) throws IOException {
        Sel32Png.Image image = Sel32Png.read(png);
        int width = image.width();
        int height = image.height();
        Sel32Transport.Decoded decoded = Sel32Transport.decode(image.pixels(), width, height);
        Sel32Transport.Frame frame = decoded.frame();
        Sel32Engine.Recovery restored = Sel32Engine.recover(image.pixels(), width, height, frame.reservedRows(),
                frame.mode(), frame.predictor(), frame.threshold(), frame.tau(), frame.payloadLength(),
                frame.map(), frame.tiles());
        Sel32Transport.validateUntouched(image.pixels(), restored.cover(), width, height, frame.reservedRows(),
                decoded.compressedMapLength());
        return new DecodedCover(new Sel32Png.Image(width, height, restored.cover()), restored.payload());
    }

    private static IOException insufficient() {
        return new IOException("Insufficient capacity for SEL-32 payload and recovery data");
    }

    private static Candidate better(Candidate current, Candidate candidate) {
        return current == null || ORDER.compare(candidate, current) < 0 ? candidate : current;
    }

    /** Searches eligible configurations in distortion order while retaining capacity bounds. */
    private static final class Search {
        private final Sel32Png.Image cover;
        private final byte[] payload;
        private final int firstReservation;
        private final int payloadOnes;
        private final int[] reservedOnes;

        private Search(Sel32Png.Image cover, byte[] payload) {
            this.cover = cover;
            this.payload = payload;
            firstReservation = (Sel32Transport.HEADER_BITS + cover.width() - 1) / cover.width();
            int ones = 0;
            for (byte value : payload) {
                ones += Integer.bitCount(Byte.toUnsignedInt(value));
            }
            payloadOnes = ones;
            reservedOnes = new int[cover.height()];
            for (int rows = 1; rows < cover.height(); rows++) {
                int start = (cover.height() - rows) * cover.width();
                ones = reservedOnes[rows - 1];
                for (int i = start; i < start + cover.width(); i++) {
                    ones += cover.pixels()[i] & 1;
                }
                reservedOnes[rows] = ones;
            }
        }

        private Candidate bestFixed() throws IOException {
            Candidate best = null;
            for (int predictor = 0; predictor < PREDICTORS; predictor++) {
                Sel32Engine.CapacityBounds bounds = bounds(predictor);
                for (int threshold = 0; threshold < THRESHOLDS; threshold++) {
                    for (int rows = firstReservation; rows <= cover.height() - 2; rows++) {
                        if (!canFit(bounds, threshold, rows)) {
                            break;
                        }
                        Trial trial = trial(rows, Sel32Engine.FIXED, predictor, threshold, 0, 0);
                        if (trial.exhausted()) {
                            break;
                        }
                        if (trial.candidate() != null) {
                            best = better(best, trial.candidate());
                            break;
                        }
                    }
                }
            }
            return best;
        }

        private Candidate bestSelected(Candidate fixed) throws IOException {
            Candidate best = fixed;
            int predictor = fixed.frame().predictor();
            Sel32Engine.CapacityBounds bounds = bounds(predictor);
            int remaining = THRESHOLDS * PERCENTILES;
            boolean[][] finished = new boolean[THRESHOLDS][PERCENTILES];
            int[] exhaustedThrough = new int[THRESHOLDS];
            Arrays.fill(exhaustedThrough, -1);
            for (int rows = firstReservation; rows <= cover.height() - 2 && remaining > 0; rows++) {
                int[] cutoffs = Sel32Engine.cutoffs(cover.pixels(), cover.width(), cover.height() - rows);
                for (int threshold = 0; threshold < THRESHOLDS; threshold++) {
                    boolean possible = canFit(bounds, threshold, rows);
                    int previousCutoff = -1;
                    Candidate candidate = null;
                    for (int rank = 0; rank < PERCENTILES; rank++) {
                        if (finished[threshold][rank]) {
                            continue;
                        }
                        int cutoff = cutoffs[rank];
                        if (possible && cutoff != previousCutoff) {
                            previousCutoff = cutoff;
                            candidate = null;
                            if (cutoff > exhaustedThrough[threshold]) {
                                Trial trial = trial(rows, Sel32Engine.SELECTED, predictor, threshold, cutoff, rank);
                                candidate = trial.candidate();
                                updateExhaustedCutoff(exhaustedThrough, threshold, cutoff, trial);
                            }
                        }
                        if (candidate != null) {
                            best = better(best, candidate);
                        }
                        if (!possible || candidate != null) {
                            finished[threshold][rank] = true;
                            remaining--;
                        }
                    }
                }
            }
            return best;
        }

        private static void updateExhaustedCutoff(int[] exhaustedThrough, int threshold, int cutoff, Trial trial) {
            // Cropping removes eligible positions and extends the required bit stream.
            // A smaller cutoff only removes more positions. A failed side fit gives no such bound.
            if (trial.exhausted()) {
                exhaustedThrough[threshold] = cutoff;
            }
        }

        private Sel32Engine.CapacityBounds bounds(int predictor) {
            return Sel32Engine.capacityBounds(cover.pixels(), cover.width(), cover.height(), predictor);
        }

        private boolean canFit(Sel32Engine.CapacityBounds bounds, int threshold, int rows) {
            int requiredBits = payload.length * Byte.SIZE + rows * cover.width();
            return bounds.canFit(cover.height() - rows, threshold, requiredBits, payloadOnes + reservedOnes[rows]);
        }

        private Trial trial(int rows, int mode, int predictor, int threshold, int tau, int rank)
                throws IOException {
            int width = cover.width();
            int height = cover.height();
            Sel32Engine.Attempt attempt = Sel32Engine.attempt(cover.pixels(), width, height, rows, mode,
                    predictor, threshold, tau, payload);
            if (attempt == null) {
                return Trial.EXHAUSTED;
            }
            byte[] compressed = Sel32Transport.compress(attempt.map());
            if ((Sel32Transport.HEADER_BYTES + compressed.length) * Byte.SIZE > rows * width) {
                return Trial.SIDE_OVERFLOW;
            }
            Sel32Transport.Frame frame = new Sel32Transport.Frame(rows, mode, predictor, threshold, tau,
                    payload.length, attempt.tiles(), attempt.map());
            long sideDistortion = Sel32Transport.sideSquaredError(cover.pixels(), width, height, frame,
                    compressed);
            return new Trial(new Candidate(attempt, frame, compressed, rank,
                    attempt.activeDistortion() + sideDistortion), false);
        }
    }
}
