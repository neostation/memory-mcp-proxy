"""純標準函式庫 Git 風格三方分析合併引擎（Three-Way Merge）與 Merge Base 管理。

English: stdlib Git-style three-way merge engine and merge-base store.
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class MergeResult:
    merged_text: str
    has_conflict: bool
    strategy: str  # "identical" | "ff_local" | "ff_remote" | "auto_merged" | "conflict"


def _non_equal_edits(base: Sequence[str], target: Sequence[str]) -> List[Tuple[int, int, List[str]]]:
    sm = difflib.SequenceMatcher(None, base, target, autojunk=False)
    edits: List[Tuple[int, int, List[str]]] = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag != "equal":
            edits.append((i1, i2, list(target[j1:j2])))
    return edits


def _overlaps(a: Tuple[int, int], b: Tuple[int, int]) -> bool:
    a0, a1 = a
    b0, b1 = b
    if a0 == a1 and b0 == b1:
        return a0 == b0
    if a0 == a1:
        return b0 <= a0 <= b1
    if b0 == b1:
        return a0 <= b0 <= a1
    return max(a0, b0) < min(a1, b1)


def three_way_merge_text(base_text: Optional[str], local_text: str, remote_text: str) -> MergeResult:
    """對文字檔執行 Git 風格三方分析合併。

    - 若無共同祖先 (`base_text is None`)：兩邊內容相同回傳 `identical`，否則標記衝突以免靜默覆蓋。
    - 若僅單邊相對於 `base` 修改：直接 Fast-Forward (`ff_local` / `ff_remote`)。
    - 若雙邊皆改且不重疊：無損自動合併 (`auto_merged`)。
    - 若雙邊修改同一區塊且內容不同：產出 Git 衝突標記 (`conflict`)。
    """
    if local_text == remote_text:
        return MergeResult(merged_text=local_text, has_conflict=False, strategy="identical")

    if base_text is None:
        conflict_text = (
            "<<<<<<< LOCAL\n"
            + local_text
            + ("" if local_text.endswith("\n") or not local_text else "\n")
            + "=======\n"
            + remote_text
            + ("" if remote_text.endswith("\n") or not remote_text else "\n")
            + ">>>>>>> PEER\n"
        )
        return MergeResult(merged_text=conflict_text, has_conflict=True, strategy="conflict")

    if local_text == base_text:
        return MergeResult(merged_text=remote_text, has_conflict=False, strategy="ff_remote")
    if remote_text == base_text:
        return MergeResult(merged_text=local_text, has_conflict=False, strategy="ff_local")

    base_lines = base_text.splitlines(keepends=True)
    local_lines = local_text.splitlines(keepends=True)
    remote_lines = remote_text.splitlines(keepends=True)

    l_edits = _non_equal_edits(base_lines, local_lines)
    r_edits = _non_equal_edits(base_lines, remote_lines)

    out: List[str] = []
    pos = 0
    li = 0
    ri = 0
    has_conflict = False

    def _ensure_nl(lines: List[str]) -> List[str]:
        if lines and not lines[-1].endswith("\n"):
            return lines[:-1] + [lines[-1] + "\n"]
        return lines

    while li < len(l_edits) or ri < len(r_edits):
        has_l = li < len(l_edits)
        has_r = ri < len(r_edits)

        # 區間首尾相接（例如 [0,1) 與 [1,2)）不算重疊，可依序套用（BUG-01）；
        # 是否重疊一律交給 _overlaps 判定，邊界插入仍會被視為重疊而進入衝突處理。
        if has_l and (not has_r or l_edits[li][1] <= r_edits[ri][0] and not _overlaps(l_edits[li][:2], r_edits[ri][:2])):
            b0, b1, l_rep = l_edits[li]
            out.extend(base_lines[pos:b0])
            out.extend(l_rep)
            pos = b1
            li += 1
            continue

        if has_r and (not has_l or r_edits[ri][1] <= l_edits[li][0] and not _overlaps(l_edits[li][:2], r_edits[ri][:2])):
            b0, b1, r_rep = r_edits[ri]
            out.extend(base_lines[pos:b0])
            out.extend(r_rep)
            pos = b1
            ri += 1
            continue

        # 存在重疊或同時在相同位置修改：收集所有鏈式重疊的編輯區塊並形成一個合併群組
        grp_start = min(l_edits[li][0], r_edits[ri][0])
        grp_end = max(l_edits[li][1], r_edits[ri][1])
        l_group = [l_edits[li]]
        r_group = [r_edits[ri]]
        li += 1
        ri += 1

        changed = True
        while changed:
            changed = False
            while li < len(l_edits) and _overlaps((grp_start, grp_end), l_edits[li][:2]):
                grp_start = min(grp_start, l_edits[li][0])
                grp_end = max(grp_end, l_edits[li][1])
                l_group.append(l_edits[li])
                li += 1
                changed = True
            while ri < len(r_edits) and _overlaps((grp_start, grp_end), r_edits[ri][:2]):
                grp_start = min(grp_start, r_edits[ri][0])
                grp_end = max(grp_end, r_edits[ri][1])
                r_group.append(r_edits[ri])
                ri += 1
                changed = True

        out.extend(base_lines[pos:grp_start])

        def _render_side(group: List[Tuple[int, int, List[str]]]) -> List[str]:
            buf: List[str] = []
            cur = grp_start
            for b0, b1, rep in group:
                buf.extend(base_lines[cur:b0])
                buf.extend(rep)
                cur = b1
            buf.extend(base_lines[cur:grp_end])
            return buf

        l_rendered = _render_side(l_group)
        r_rendered = _render_side(r_group)

        if l_rendered == r_rendered:
            out.extend(l_rendered)
        else:
            has_conflict = True
            out.append("<<<<<<< LOCAL\n")
            out.extend(_ensure_nl(l_rendered))
            out.append("=======\n")
            out.extend(_ensure_nl(r_rendered))
            out.append(">>>>>>> PEER\n")

        pos = grp_end

    out.extend(base_lines[pos:])
    merged = "".join(out)
    return MergeResult(
        merged_text=merged,
        has_conflict=has_conflict,
        strategy="conflict" if has_conflict else "auto_merged",
    )
