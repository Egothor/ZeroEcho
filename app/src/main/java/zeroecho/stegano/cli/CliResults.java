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
package zeroecho.stegano.cli;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.ChannelStatistics;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Comparison;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Distortion;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Structure;

/** Maps typed analytical results to stable command fields and renders them. */
final class CliResults {
    private static final char FIRST_PRINTABLE = ' ';

    private CliResults() {}

    /* default */ static Map<String, Object> object(Object... fields) {
        Map<String, Object> values = new LinkedHashMap<>();
        for (int i = 0; i < fields.length; i += 2) {
            values.put((String) fields[i], fields[i + 1]);
        }
        return values;
    }

    /* default */ static Map<String, Object> structure(Structure result) {
        return object("format", result.format(), "width", result.width(), "height", result.height(),
                "sampleBits", result.sampleBits(), "components", result.components(),
                "sampleAnalysisSupported", result.sampleAnalysisSupported(), "structurallyValid", result.structurallyValid(),
                "trailingBytes", result.trailingBytes(), "elements", result.elements().stream().map(item ->
                        object("identifier", item.identifier(), "offset", item.offset(), "dataBytes", item.dataBytes(),
                                "kind", item.kind())).toList(), "findings", result.findings().stream().map(item ->
                        object("code", item.code(), "offset", item.offset())).toList());
    }

    /* default */ static Map<String, Object> statistics(List<ChannelStatistics> channels) {
        return object("channels", channels.stream().map(result -> object(
                "channel", result.channel(), "sampleCount", result.sampleCount(),
                "histogram", result.histogram().isEmpty() ? null : result.histogram(),
                "moments", result.moments().map(value -> object("mean", value.mean(), "variance", value.variance()))
                        .orElse(null),
                "entropy", result.entropy().isPresent() ? result.entropy().getAsDouble() : null,
                "horizontalCorrelation", result.horizontalCorrelation().isPresent()
                        ? result.horizontalCorrelation().getAsDouble() : null,
                "lsbPairs", result.lsbPairs().map(value -> object("chiSquare", value.chiSquare(),
                        "occupiedPairs", value.occupiedPairs(), "pairsWithExpectedAtLeastFive",
                        value.pairsWithExpectedAtLeastFive())).orElse(null))).toList());
    }

    /* default */ static Map<String, Object> comparison(Comparison result) {
        return object("width", result.width(), "height", result.height(), "aggregate", distortion(result.aggregate()),
                "channels", result.channels().stream().map(channel ->
                        object("channel", channel.channel(), "distortion", distortion(channel.distortion()))).toList());
    }

    private static Map<String, Object> distortion(Distortion result) {
        return object("sampleCount", result.sampleCount(), "meanSquaredError", result.meanSquaredError(),
                "meanAbsoluteError", result.meanAbsoluteError(), "psnrDb", result.peakSignalToNoiseRatio(),
                "identical", result.maxAbsoluteDeviation() == 0, "maxAbsoluteDeviation", result.maxAbsoluteDeviation(),
                "changedSampleProportion", result.changedSampleProportion());
    }

    /* default */ static String render(Map<String, Object> fields, boolean json) {
        StringBuilder text = new StringBuilder();
        if (json) {
            writeJson(text, fields);
            text.append('\n');
        } else {
            writeHuman(text, "", fields);
        }
        return text.toString();
    }

    private static void writeJson(StringBuilder text, Object value) {
        switch (value) {
            case null -> text.append("null");
            case Map<?, ?> map -> {
                text.append('{');
                boolean first = true;
                for (Map.Entry<?, ?> field : map.entrySet()) {
                    if (!first) {
                        text.append(',');
                    }
                    first = false;
                    quoted(text, field.getKey().toString());
                    text.append(':');
                    writeJson(text, field.getValue());
                }
                text.append('}');
            }
            case List<?> list -> {
                text.append('[');
                for (int i = 0; i < list.size(); i++) {
                    if (i > 0) {
                        text.append(',');
                    }
                    writeJson(text, list.get(i));
                }
                text.append(']');
            }
            case Double number -> text.append(Double.isFinite(number) ? number.toString() : "null");
            case Boolean flag -> text.append(flag);
            case Number number -> text.append(number);
            default -> quoted(text, value.toString());
        }
    }

    private static void quoted(StringBuilder text, String value) {
        text.append('"');
        for (int i = 0; i < value.length(); i++) {
            char position = value.charAt(i);
            if (position == '"' || position == '\\') {
                text.append('\\').append(position);
            } else if (position < FIRST_PRINTABLE) {
                text.append("\\u00").append(Character.forDigit(position >>> 4, 16))
                        .append(Character.forDigit(position & 15, 16));
            } else {
                text.append(position);
            }
        }
        text.append('"');
    }

    private static void writeHuman(StringBuilder text, String name, Object value) {
        if (value instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> field : map.entrySet()) {
                writeHuman(text, name.isEmpty() ? field.getKey().toString() : name + "." + field.getKey(), field.getValue());
            }
        } else if (value instanceof List<?> list && !list.isEmpty() && list.getFirst() instanceof Map<?, ?>) {
            for (int i = 0; i < list.size(); i++) {
                writeHuman(text, name + "[" + i + "]", list.get(i));
            }
        } else {
            text.append(name).append(": ").append(value == null ? "unavailable" : value).append('\n');
        }
    }
}
