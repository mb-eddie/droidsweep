package com.google.zxing.common.detector;

import com.google.zxing.NotFoundException;
import com.google.zxing.ResultPoint;
import com.google.zxing.common.BitMatrix;

/* JADX INFO: loaded from: classes2.dex */
@Deprecated
public final class MonochromeRectangleDetector {
    private static final int MAX_MODULES = 32;
    private final BitMatrix image;

    public MonochromeRectangleDetector(BitMatrix image) {
        this.image = image;
    }

    public ResultPoint[] detect() throws NotFoundException {
        int height = this.image.getHeight();
        int width = this.image.getWidth();
        int halfHeight = height / 2;
        int halfWidth = width / 2;
        int deltaY = Math.max(1, height / 256);
        int deltaX = Math.max(1, width / 256);
        int top = ((int) findCornerFromCenter(halfWidth, 0, 0, width, halfHeight, -deltaY, 0, height, halfWidth / 2).getY()) - 1;
        ResultPoint pointB = findCornerFromCenter(halfWidth, -deltaX, 0, width, halfHeight, 0, top, height, halfHeight / 2);
        int left = ((int) pointB.getX()) - 1;
        ResultPoint pointC = findCornerFromCenter(halfWidth, deltaX, left, width, halfHeight, 0, top, height, halfHeight / 2);
        int right = ((int) pointC.getX()) + 1;
        ResultPoint pointD = findCornerFromCenter(halfWidth, 0, left, right, halfHeight, deltaY, top, height, halfWidth / 2);
        int bottom = ((int) pointD.getY()) + 1;
        ResultPoint pointA = findCornerFromCenter(halfWidth, 0, left, right, halfHeight, -deltaY, top, bottom, halfWidth / 4);
        return new ResultPoint[]{pointA, pointB, pointC, pointD};
    }

    private ResultPoint findCornerFromCenter(int centerX, int deltaX, int left, int right, int centerY, int deltaY, int top, int bottom, int maxWhiteRun) throws NotFoundException {
        int x;
        int[] range;
        int[] lastRange = null;
        int x2 = centerX;
        int y = centerY;
        while (y < bottom && y >= top && x2 < right && x2 >= left) {
            if (deltaX == 0) {
                range = blackWhiteRange(y, maxWhiteRun, left, right, true);
                x = x2;
            } else {
                x = x2;
                range = blackWhiteRange(x, maxWhiteRun, top, bottom, false);
            }
            if (range == null) {
                if (lastRange == null) {
                    throw NotFoundException.getNotFoundInstance();
                }
                if (deltaX == 0) {
                    int lastY = y - deltaY;
                    if (lastRange[0] < centerX) {
                        if (lastRange[1] > centerX) {
                            return new ResultPoint(lastRange[deltaY > 0 ? (char) 0 : (char) 1], lastY);
                        }
                        return new ResultPoint(lastRange[0], lastY);
                    }
                    return new ResultPoint(lastRange[1], lastY);
                }
                int lastX = x - deltaX;
                if (lastRange[0] < centerY) {
                    if (lastRange[1] > centerY) {
                        return new ResultPoint(lastX, lastRange[deltaX < 0 ? (char) 0 : (char) 1]);
                    }
                    return new ResultPoint(lastX, lastRange[0]);
                }
                return new ResultPoint(lastX, lastRange[1]);
            }
            lastRange = range;
            y += deltaY;
            x2 = x + deltaX;
        }
        throw NotFoundException.getNotFoundInstance();
    }

    /* JADX WARN: Code duplicated, block: B:15:0x0021  */
    /* JADX WARN: Code duplicated, block: B:41:0x005a  */
    /* JADX WARN: Code duplicated, block: B:70:0x002c A[SYNTHETIC] */
    /* JADX WARN: Code duplicated, block: B:71:0x0032 A[EDGE_INSN: B:71:0x0032->B:22:0x0032 BREAK  A[LOOP:1: B:13:0x001d->B:75:0x001d], SYNTHETIC] */
    /* JADX WARN: Code duplicated, block: B:72:0x0032 A[EDGE_INSN: B:72:0x0032->B:22:0x0032 BREAK  A[LOOP:1: B:13:0x001d->B:75:0x001d], SYNTHETIC] */
    /* JADX WARN: Code duplicated, block: B:73:0x0025 A[SYNTHETIC] */
    /* JADX WARN: Code duplicated, block: B:74:0x0032 A[EDGE_INSN: B:74:0x0032->B:22:0x0032 BREAK  A[LOOP:1: B:13:0x001d->B:75:0x001d], SYNTHETIC] */
    /* JADX WARN: Code duplicated, block: B:76:0x001d A[SYNTHETIC] */
    /* JADX WARN: Code duplicated, block: B:77:0x001d A[SYNTHETIC] */
    /* JADX WARN: Code duplicated, block: B:88:0x006b A[EDGE_INSN: B:88:0x006b->B:48:0x006b BREAK  A[LOOP:3: B:39:0x0056->B:93:0x0056], SYNTHETIC] */
    /* JADX WARN: Code duplicated, block: B:89:0x0065 A[SYNTHETIC] */
    /* JADX WARN: Code duplicated, block: B:90:0x006b A[EDGE_INSN: B:90:0x006b->B:48:0x006b BREAK  A[LOOP:3: B:39:0x0056->B:93:0x0056], SYNTHETIC] */
    /* JADX WARN: Code duplicated, block: B:91:0x005e A[SYNTHETIC] */
    /* JADX WARN: Code duplicated, block: B:92:0x006b A[EDGE_INSN: B:92:0x006b->B:48:0x006b BREAK  A[LOOP:3: B:39:0x0056->B:93:0x0056], SYNTHETIC] */
    /* JADX WARN: Code duplicated, block: B:94:0x0056 A[SYNTHETIC] */
    /* JADX WARN: Code duplicated, block: B:95:0x0056 A[SYNTHETIC] */
    private int[] blackWhiteRange(int fixedDimension, int maxWhiteRun, int minDim, int maxDim, boolean horizontal) {
        BitMatrix bitMatrix;
        BitMatrix bitMatrix2;
        int start = (minDim + maxDim) / 2;
        while (start >= minDim) {
            BitMatrix bitMatrix3 = this.image;
            if (!horizontal) {
                if (bitMatrix3.get(fixedDimension, start)) {
                    start--;
                } else {
                    int whiteRunStart = start;
                    while (true) {
                        start--;
                        if (start >= minDim) {
                            break;
                            break;
                        }
                        bitMatrix2 = this.image;
                        if (horizontal) {
                            if (bitMatrix2.get(start, fixedDimension)) {
                                break;
                                break;
                            }
                        } else if (bitMatrix2.get(fixedDimension, start)) {
                            break;
                            break;
                        }
                    }
                    int whiteRunSize = whiteRunStart - start;
                    if (start >= minDim) {
                    }
                    start = whiteRunStart;
                    break;
                }
            } else if (bitMatrix3.get(start, fixedDimension)) {
                start--;
            } else {
                int whiteRunStart2 = start;
                while (true) {
                    start--;
                    if (start >= minDim) {
                        break;
                    }
                    bitMatrix2 = this.image;
                    if (horizontal) {
                        if (bitMatrix2.get(start, fixedDimension)) {
                            break;
                        }
                    } else if (bitMatrix2.get(fixedDimension, start)) {
                        break;
                    }
                }
                int whiteRunSize2 = whiteRunStart2 - start;
                if (start >= minDim || whiteRunSize2 > maxWhiteRun) {
                    start = whiteRunStart2;
                    break;
                }
            }
        }
        int start2 = start + 1;
        int end = start;
        while (end < maxDim) {
            BitMatrix bitMatrix4 = this.image;
            if (!horizontal) {
                if (bitMatrix4.get(fixedDimension, end)) {
                    end++;
                } else {
                    int whiteRunStart3 = end;
                    while (true) {
                        end++;
                        if (end < maxDim) {
                            break;
                            break;
                        }
                        bitMatrix = this.image;
                        if (horizontal) {
                            if (bitMatrix.get(end, fixedDimension)) {
                                break;
                                break;
                            }
                        } else if (bitMatrix.get(fixedDimension, end)) {
                            break;
                            break;
                        }
                    }
                    int whiteRunSize3 = end - whiteRunStart3;
                    if (end < maxDim) {
                    }
                    end = whiteRunStart3;
                    break;
                }
            } else if (bitMatrix4.get(end, fixedDimension)) {
                end++;
            } else {
                int whiteRunStart4 = end;
                while (true) {
                    end++;
                    if (end < maxDim) {
                        break;
                    }
                    bitMatrix = this.image;
                    if (horizontal) {
                        if (bitMatrix.get(end, fixedDimension)) {
                            break;
                        }
                    } else if (bitMatrix.get(fixedDimension, end)) {
                        break;
                    }
                }
                int whiteRunSize4 = end - whiteRunStart4;
                if (end < maxDim || whiteRunSize4 > maxWhiteRun) {
                    end = whiteRunStart4;
                    break;
                }
            }
        }
        int end2 = end - 1;
        if (end2 > start2) {
            return new int[]{start2, end2};
        }
        return null;
    }
}
