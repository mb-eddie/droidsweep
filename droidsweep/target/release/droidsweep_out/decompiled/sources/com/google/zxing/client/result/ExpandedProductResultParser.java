package com.google.zxing.client.result;

import androidx.constraintlayout.widget.ConstraintLayout;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.Result;
import java.util.HashMap;
import java.util.Map;

/* JADX INFO: loaded from: classes2.dex */
public final class ExpandedProductResultParser extends ResultParser {
    /* JADX WARN: Can't fix incorrect switch cases order, some code will duplicate */
    /* JADX WARN: Code duplicated, block: B:119:0x0204  */
    @Override // com.google.zxing.client.result.ResultParser
    public ExpandedProductParsedResult parse(Result result) {
        ExpandedProductParsedResult expandedProductParsedResult = null;
        if (result.getBarcodeFormat() != BarcodeFormat.RSS_EXPANDED) {
            return null;
        }
        String rawText = getMassagedText(result);
        Map<String, String> uncommonAIs = new HashMap<>();
        String productionDate = null;
        String productID = null;
        String price = null;
        String weight = null;
        String packagingDate = null;
        int i = 0;
        String priceIncrement = null;
        String priceIncrement2 = null;
        String weightType = null;
        String bestBeforeDate = null;
        String priceCurrency = null;
        String priceCurrency2 = null;
        String weightIncrement = null;
        String expirationDate = null;
        while (true) {
            expandedProductParsedResult = expandedProductParsedResult;
            if (i < rawText.length()) {
                String ai = findAIvalue(i, rawText);
                if (ai == null) {
                    return expandedProductParsedResult;
                }
                byte b = 2;
                int i2 = ai.length() + 2 + i;
                String value = findValue(i2, rawText);
                i = i2 + value.length();
                String price2 = productID;
                switch (ai.hashCode()) {
                    case 1536:
                        if (!ai.equals("00")) {
                            b = -1;
                        } else {
                            b = 0;
                        }
                        break;
                    case 1537:
                        if (!ai.equals("01")) {
                            b = -1;
                        } else {
                            b = 1;
                        }
                        break;
                    case 1567:
                        if (!ai.equals("10")) {
                            b = -1;
                        }
                        break;
                    case 1568:
                        if (!ai.equals("11")) {
                            b = -1;
                        } else {
                            b = 3;
                        }
                        break;
                    case 1570:
                        if (!ai.equals("13")) {
                            b = -1;
                        } else {
                            b = 4;
                        }
                        break;
                    case 1572:
                        if (!ai.equals("15")) {
                            b = -1;
                        } else {
                            b = 5;
                        }
                        break;
                    case 1574:
                        if (!ai.equals("17")) {
                            b = -1;
                        } else {
                            b = 6;
                        }
                        break;
                    case 1567966:
                        if (!ai.equals("3100")) {
                            b = -1;
                        } else {
                            b = 7;
                        }
                        break;
                    case 1567967:
                        if (!ai.equals("3101")) {
                            b = -1;
                        } else {
                            b = 8;
                        }
                        break;
                    case 1567968:
                        if (!ai.equals("3102")) {
                            b = -1;
                        } else {
                            b = 9;
                        }
                        break;
                    case 1567969:
                        if (!ai.equals("3103")) {
                            b = -1;
                        } else {
                            b = 10;
                        }
                        break;
                    case 1567970:
                        if (!ai.equals("3104")) {
                            b = -1;
                        } else {
                            b = 11;
                        }
                        break;
                    case 1567971:
                        if (!ai.equals("3105")) {
                            b = -1;
                        } else {
                            b = 12;
                        }
                        break;
                    case 1567972:
                        if (!ai.equals("3106")) {
                            b = -1;
                        } else {
                            b = 13;
                        }
                        break;
                    case 1567973:
                        if (!ai.equals("3107")) {
                            b = -1;
                        } else {
                            b = 14;
                        }
                        break;
                    case 1567974:
                        if (!ai.equals("3108")) {
                            b = -1;
                        } else {
                            b = 15;
                        }
                        break;
                    case 1567975:
                        if (!ai.equals("3109")) {
                            b = -1;
                        } else {
                            b = 16;
                        }
                        break;
                    case 1568927:
                        if (!ai.equals("3200")) {
                            b = -1;
                        } else {
                            b = 17;
                        }
                        break;
                    case 1568928:
                        if (!ai.equals("3201")) {
                            b = -1;
                        } else {
                            b = 18;
                        }
                        break;
                    case 1568929:
                        if (!ai.equals("3202")) {
                            b = -1;
                        } else {
                            b = 19;
                        }
                        break;
                    case 1568930:
                        if (!ai.equals("3203")) {
                            b = -1;
                        } else {
                            b = 20;
                        }
                        break;
                    case 1568931:
                        if (!ai.equals("3204")) {
                            b = -1;
                        } else {
                            b = 21;
                        }
                        break;
                    case 1568932:
                        if (!ai.equals("3205")) {
                            b = -1;
                        } else {
                            b = 22;
                        }
                        break;
                    case 1568933:
                        if (!ai.equals("3206")) {
                            b = -1;
                        } else {
                            b = 23;
                        }
                        break;
                    case 1568934:
                        if (!ai.equals("3207")) {
                            b = -1;
                        } else {
                            b = 24;
                        }
                        break;
                    case 1568935:
                        if (!ai.equals("3208")) {
                            b = -1;
                        } else {
                            b = 25;
                        }
                        break;
                    case 1568936:
                        if (!ai.equals("3209")) {
                            b = -1;
                        } else {
                            b = 26;
                        }
                        break;
                    case 1575716:
                        if (!ai.equals("3920")) {
                            b = -1;
                        } else {
                            b = 27;
                        }
                        break;
                    case 1575717:
                        if (!ai.equals("3921")) {
                            b = -1;
                        } else {
                            b = 28;
                        }
                        break;
                    case 1575718:
                        if (!ai.equals("3922")) {
                            b = -1;
                        } else {
                            b = 29;
                        }
                        break;
                    case 1575719:
                        if (!ai.equals("3923")) {
                            b = -1;
                        } else {
                            b = 30;
                        }
                        break;
                    case 1575747:
                        if (!ai.equals("3930")) {
                            b = -1;
                        } else {
                            b = 31;
                        }
                        break;
                    case 1575748:
                        if (!ai.equals("3931")) {
                            b = -1;
                        } else {
                            b = 32;
                        }
                        break;
                    case 1575749:
                        if (!ai.equals("3932")) {
                            b = -1;
                        } else {
                            b = 33;
                        }
                        break;
                    case 1575750:
                        if (!ai.equals("3933")) {
                            b = -1;
                        } else {
                            b = 34;
                        }
                        break;
                    default:
                        b = -1;
                        break;
                }
                switch (b) {
                    case 0:
                        packagingDate = value;
                        productID = price2;
                        break;
                    case 1:
                        productionDate = value;
                        productID = price2;
                        break;
                    case 2:
                        bestBeforeDate = value;
                        productID = price2;
                        break;
                    case 3:
                        expirationDate = value;
                        productID = price2;
                        break;
                    case 4:
                        weight = value;
                        productID = price2;
                        break;
                    case 5:
                        weightType = value;
                        productID = price2;
                        break;
                    case 6:
                        weightIncrement = value;
                        productID = price2;
                        break;
                    case 7:
                    case 8:
                    case 9:
                    case 10:
                    case 11:
                    case 12:
                    case 13:
                    case 14:
                    case 15:
                    case 16:
                        price = value;
                        priceIncrement2 = ExpandedProductParsedResult.KILOGRAM;
                        priceCurrency2 = ai.substring(3);
                        productID = price2;
                        break;
                    case 17:
                    case 18:
                    case 19:
                    case 20:
                    case 21:
                    case 22:
                    case 23:
                    case 24:
                    case 25:
                    case 26:
                        price = value;
                        priceIncrement2 = ExpandedProductParsedResult.POUND;
                        priceCurrency2 = ai.substring(3);
                        productID = price2;
                        break;
                    case 27:
                    case 28:
                    case ConstraintLayout.LayoutParams.Table.LAYOUT_CONSTRAINT_HORIZONTAL_BIAS /* 29 */:
                    case 30:
                        priceIncrement = ai.substring(3);
                        productID = value;
                        i = i;
                        break;
                    case ConstraintLayout.LayoutParams.Table.LAYOUT_CONSTRAINT_WIDTH_DEFAULT /* 31 */:
                    case 32:
                    case 33:
                    case 34:
                        if (value.length() < 4) {
                            return expandedProductParsedResult;
                        }
                        String price3 = value.substring(3);
                        priceCurrency = value.substring(0, 3);
                        priceIncrement = ai.substring(3);
                        i = i;
                        productID = price3;
                        break;
                        break;
                    default:
                        uncommonAIs.put(ai, value);
                        productID = price2;
                        break;
                }
            } else {
                String price4 = productID;
                return new ExpandedProductParsedResult(rawText, productionDate, packagingDate, bestBeforeDate, expirationDate, weight, weightType, weightIncrement, price, priceIncrement2, priceCurrency2, price4, priceIncrement, priceCurrency, uncommonAIs);
            }
        }
    }

    private static String findAIvalue(int i, String rawText) {
        if (rawText.charAt(i) != '(') {
            return null;
        }
        CharSequence rawTextAux = rawText.substring(i + 1);
        StringBuilder buf = new StringBuilder();
        for (int index = 0; index < rawTextAux.length(); index++) {
            char currentChar = rawTextAux.charAt(index);
            if (currentChar != ')') {
                if (currentChar < '0' || currentChar > '9') {
                    return null;
                }
                buf.append(currentChar);
            } else {
                return buf.toString();
            }
        }
        return buf.toString();
    }

    private static String findValue(int i, String rawText) {
        StringBuilder buf = new StringBuilder();
        String rawTextAux = rawText.substring(i);
        for (int index = 0; index < rawTextAux.length(); index++) {
            char c = rawTextAux.charAt(index);
            if (c == '(') {
                if (findAIvalue(index, rawTextAux) != null) {
                    break;
                }
                buf.append('(');
            } else {
                buf.append(c);
            }
        }
        return buf.toString();
    }
}
