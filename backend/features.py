"""
DICD behavioural feature extraction.

Input:
    events: list[dict]
        Expected event types include keydown, keyup, mousemove, click, and scroll.
        Timestamps may be numeric seconds/milliseconds or ISO-8601 strings.

Output:
    A flat list of exactly 58 floats, in CONTRACTS.md section 4 order.

Sparse-window information:
    extract_features.last_sparse_notes contains notes for modalities that had
    no usable events. The returned feature vector itself remains exactly
    58 floats, as required by the contract.

Privacy:
    This module never reads or stores literal typed characters. Keyboard
    patterns use only safe key categories (alnum, space, backspace,
    modifier, other) when those are supplied by the SDK.
"""

from __future__ import annotations

from datetime import datetime, timezone
from math import atan2, cos, hypot, log2, pi, sin, sqrt
from statistics import mean, pstdev
from typing import Any, Iterable


def _get(event: dict, *keys: str, default=None):
    for key in keys:
        if key in event and event[key] is not None:
            return event[key]
    return default


def _etype(event: dict) -> str:
    return str(_get(event, "type", "event", "event_type", default="")).lower()


def _timestamp(event: dict):
    value = _get(event, "t", "timestamp", "ts", "time", "created_at")
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.timestamp()
    if isinstance(value, (int, float)):
        value = float(value)
        # Treat large epoch values as milliseconds.
        return value / 1000.0 if value > 10_000_000_000 else value
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except (ValueError, OverflowError):
            try:
                value = float(value)
                return value / 1000.0 if value > 10_000_000_000 else value
            except ValueError:
                return None
    return None


def _number(value, default=0.0):
    try:
        result = float(value)
        return result if result == result and abs(result) != float("inf") else default
    except (TypeError, ValueError):
        return default


def _stats(values: list[float]):
    if not values:
        return [0.0] * 5
    ordered = sorted(values)

    def percentile(p):
        if len(ordered) == 1:
            return ordered[0]
        pos = (len(ordered) - 1) * p
        lo = int(pos)
        hi = min(lo + 1, len(ordered) - 1)
        frac = pos - lo
        return ordered[lo] * (1.0 - frac) + ordered[hi] * frac

    return [
        float(mean(values)),
        float(pstdev(values)) if len(values) > 1 else 0.0,
        float(percentile(0.05)),
        float(percentile(0.50)),
        float(percentile(0.95)),
    ]


def _safe_category(event: dict) -> str:
    # Do not inspect literal key text. Only use the SDK's safe category field.
    category = _get(event, "key", "key_category", "category", "keyCategory", default="other")
    category = str(category).lower()
    return category if category in {"alnum", "space", "backspace", "modifier", "other"} else "other"


def _entropy(values: list[str]) -> float:
    if not values:
        return 0.0
    counts = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    total = float(len(values))
    return float(-sum((n / total) * log2(n / total) for n in counts.values()))


def _duration_seconds(events: list[dict]) -> float:
    times = sorted(t for t in (_timestamp(e) for e in events) if t is not None)
    return max(0.0, times[-1] - times[0]) if len(times) >= 2 else 0.0


def extract_features(events: list[dict]) -> list[float]:
    """Convert an event window into exactly 58 deterministic float features."""
    if not isinstance(events, (list, tuple)):
        raise TypeError("events must be a list (or tuple) of event dictionaries")

    clean = [e for e in events if isinstance(e, dict)]
    clean.sort(key=lambda e: (_timestamp(e) is None, _timestamp(e) or 0.0))

    keydowns = [e for e in clean if _etype(e) in {"keydown", "key_down"}]
    keyups = [e for e in clean if _etype(e) in {"keyup", "key_up"}]
    moves = [e for e in clean if _etype(e) in {"mousemove", "mouse_move", "mousemove"}]
    clicks = [e for e in clean if _etype(e) in {"click", "mousedown", "mouse_down"}]
    scrolls = [e for e in clean if _etype(e) in {"scroll", "wheel"}]

    notes = []
    if not keydowns and not keyups:
        notes.append("sparse_keystroke")
    if not moves and not clicks and not scrolls:
        notes.append("sparse_mouse")
    if not clean:
        notes.append("sparse_context")
    extract_features.last_sparse_notes = notes

    # ----- Keystroke features: indices 0-25 -----
    down_by_id = {}
    dwell = []
    for e in keydowns:
        ident = _get(e, "key_id", "key", "code", "keyCode")
        if ident is not None:
            down_by_id.setdefault(str(ident), []).append(e)

    for e in keyups:
        ident = _get(e, "key_id", "key", "code", "keyCode")
        if ident is None:
            continue
        bucket = down_by_id.get(str(ident), [])
        if bucket:
            start = bucket.pop(0)
            t0, t1 = _timestamp(start), _timestamp(e)
            if t0 is not None and t1 is not None and t1 >= t0:
                dwell.append(t1 - t0)

    keydown_times = [(_timestamp(e), _safe_category(e)) for e in keydowns]
    keydown_times = [(t, c) for t, c in keydown_times if t is not None]
    keydown_times.sort()
    keyup_times = sorted(t for t in (_timestamp(e) for e in keyups) if t is not None)

    flight_dd = [b[0] - a[0] for a, b in zip(keydown_times, keydown_times[1:]) if b[0] >= a[0]]
    # Up-down flight time: each keydown minus the most recent preceding keyup.
    flight_ud = []
    j = 0
    previous_up = None
    for down_t, _ in keydown_times:
        while j < len(keyup_times) and keyup_times[j] <= down_t:
            previous_up = keyup_times[j]
            j += 1
        if previous_up is not None:
            flight_ud.append(down_t - previous_up)

    # Digraph/trigraph tokens use safe categories only (never literal characters).
    categories = [c for _, c in keydown_times]
    digraph_counts = {}
    for a, b in zip(categories, categories[1:]):
        token = a + ">" + b
        digraph_counts[token] = digraph_counts.get(token, 0) + 1
    trigraph_counts = {}
    for a, b, c in zip(categories, categories[1:], categories[2:]):
        token = a + ">" + b + ">" + c
        trigraph_counts[token] = trigraph_counts.get(token, 0) + 1

    # Most-supported patterns first; lexical order breaks ties deterministically.
    digraph_top = sorted(digraph_counts.items(), key=lambda item: (-item[1], item[0]))[:8]
    trigraph_top = sorted(trigraph_counts.items(), key=lambda item: (-item[1], item[0]))[:4]
    digraph_values = [float(count) for _, count in digraph_top]
    trigraph_values = [float(count) for _, count in trigraph_top]
    digraph_values += [0.0] * (8 - len(digraph_values))
    trigraph_values += [0.0] * (4 - len(trigraph_values))

    duration = _duration_seconds(clean)
    typing_cpm = (len(keydowns) / duration * 60.0) if duration > 0 else 0.0
    backspaces = sum(1 for e in keydowns if _safe_category(e) == "backspace")
    error_rate = backspaces / len(keydowns) if keydowns else 0.0
    rhythm_entropy = _entropy([str(round(v, 3)) for v in flight_dd])
    modifier_events = [e for e in keydowns if _safe_category(e) == "modifier"]
    shift_count = sum(
        1 for e in modifier_events
        if str(_get(e, "modifier", "modifier_name", "key_category_detail", default="")).lower() == "shift"
    )
    other_mod_count = sum(
        1 for e in modifier_events
        if str(_get(e, "modifier", "modifier_name", "key_category_detail", default="")).lower() in {"ctrl", "control", "alt"}
    )
    mod_shift_ratio = shift_count / len(keydowns) if keydowns else 0.0
    mod_other_ratio = other_mod_count / len(keydowns) if keydowns else 0.0

    keystroke = (
        _stats(dwell)
        + [
            float(mean(flight_dd)) if flight_dd else 0.0,
            float(pstdev(flight_dd)) if len(flight_dd) > 1 else 0.0,
            float(mean(flight_ud)) if flight_ud else 0.0,
            float(pstdev(flight_ud)) if len(flight_ud) > 1 else 0.0,
        ]
        + digraph_values
        + trigraph_values
        + [
            float(typing_cpm),
            float(error_rate),
            float(rhythm_entropy),
            float(mod_shift_ratio),
            float(mod_other_ratio),
        ]
    )

    # ----- Mouse features: indices 26-48 -----
    points = []
    for e in moves:
        x = _get(e, "x", "clientX", "client_x")
        y = _get(e, "y", "clientY", "client_y")
        t = _timestamp(e)
        if x is not None and y is not None and t is not None:
            points.append((t, _number(x), _number(y)))
    points.sort(key=lambda p: p[0])

    speeds, accels, jerks, curvatures, direction_changes = [], [], [], [], []
    path_length = 0.0
    move_duration_total = 0.0
    segment_durations = []
    headings = []
    for a, b in zip(points, points[1:]):
        dt = b[0] - a[0]
        if dt <= 0:
            continue
        dx, dy = b[1] - a[1], b[2] - a[2]
        distance = hypot(dx, dy)
        speed = distance / dt
        speeds.append(speed)
        path_length += distance
        move_duration_total += dt
        segment_durations.append(dt)
        headings.append(atan2(dy, dx))
    for a, b in zip(speeds, speeds[1:]):
        # Approximate acceleration using the mean interval between adjacent segments.
        accels.append((b - a))
    for a, b in zip(accels, accels[1:]):
        jerks.append(b - a)
    for a, b in zip(headings, headings[1:]):
        delta = abs((b - a + pi) % (2 * pi) - pi)
        curvatures.append(delta)
        if delta > (pi / 4):
            direction_changes.append(1.0)
        else:
            direction_changes.append(0.0)

    straight_distance = hypot(
        points[-1][1] - points[0][1], points[-1][2] - points[0][2]
    ) if len(points) >= 2 else 0.0
    path_efficiency = straight_distance / path_length if path_length > 0 else 0.0
    dir_change_rate = sum(direction_changes) / len(direction_changes) if direction_changes else 0.0

    click_times = sorted(t for t in (_timestamp(e) for e in clicks) if t is not None)
    click_dwell = []
    # Dwell can be calculated only when matching down/up events have durations.
    downs = [e for e in clean if _etype(e) in {"mousedown", "mouse_down"}]
    ups = [e for e in clean if _etype(e) in {"mouseup", "mouse_up"}]
    down_queue = []
    for e in sorted(downs + ups, key=lambda e: _timestamp(e) or 0.0):
        t = _timestamp(e)
        if t is None:
            continue
        if _etype(e) in {"mousedown", "mouse_down"}:
            down_queue.append(t)
        elif down_queue:
            start = down_queue.pop(0)
            if t >= start:
                click_dwell.append(t - start)

    interclick = [b - a for a, b in zip(click_times, click_times[1:]) if b >= a]
    click_rate = len(click_times) / duration if duration > 0 else 0.0
    doubleclicks = sum(1 for gap in interclick if gap <= 0.5)
    doubleclick_ratio = doubleclicks / len(click_times) if click_times else 0.0
    scroll_values = [_number(_get(e, "scroll_dy", "deltaY", "delta_y", "scroll_delta", "y", default=0.0)) for e in scrolls]
    scroll_times = sorted(t for t in (_timestamp(e) for e in scrolls) if t is not None)
    scroll_duration = (scroll_times[-1] - scroll_times[0]) if len(scroll_times) >= 2 else 0.0
    scroll_speed = sum(abs(v) for v in scroll_values) / scroll_duration if scroll_duration > 0 else 0.0
    positive = sum(1 for v in scroll_values if v > 0)
    negative = sum(1 for v in scroll_values if v < 0)
    scroll_dir_ratio = positive / (positive + negative) if positive + negative else 0.0

    active_mouse_time = sum(segment_durations)
    idle_ratio = max(0.0, min(1.0, 1.0 - active_mouse_time / duration)) if duration > 0 else 0.0
    move_duration_mean = mean(segment_durations) if segment_durations else 0.0

    mouse = (
        _stats(speeds)
        + [
            float(mean(accels)) if accels else 0.0,
            float(pstdev(accels)) if len(accels) > 1 else 0.0,
            float(mean(jerks)) if jerks else 0.0,
            float(pstdev(jerks)) if len(jerks) > 1 else 0.0,
            float(mean(curvatures)) if curvatures else 0.0,
            float(dir_change_rate),
            float(path_efficiency),
            float(mean(click_dwell)) if click_dwell else 0.0,
            float(pstdev(click_dwell)) if len(click_dwell) > 1 else 0.0,
            float(mean(interclick)) if interclick else 0.0,
            float(pstdev(interclick)) if len(interclick) > 1 else 0.0,
            float(click_rate),
            float(doubleclick_ratio),
            float(scroll_speed),
            float(scroll_dir_ratio),
            float(idle_ratio),
            float(move_duration_mean),
            float(move_duration_total),
        ]
    )

    # ----- Context features: indices 49-57 -----
    first_time = next((_timestamp(e) for e in clean if _timestamp(e) is not None), None)
    tod_sin = tod_cos = is_weekend = 0.0
    if first_time is not None:
        dt_obj = datetime.fromtimestamp(first_time, tz=timezone.utc)
        seconds = dt_obj.hour * 3600 + dt_obj.minute * 60 + dt_obj.second
        angle = 2.0 * pi * seconds / 86400.0
        tod_sin, tod_cos = sin(angle), cos(angle)
        is_weekend = 1.0 if dt_obj.weekday() >= 5 else 0.0

    def change_rate(field_names):
        vals = []
        for e in clean:
            value = _get(e, *field_names)
            if value is not None:
                vals.append(str(value))
        return 1.0 if len(set(vals)) > 1 else 0.0

    ip_change = change_rate(("ip", "ip_address"))
    asn_change = change_rate(("asn",))
    ua_change = change_rate(("user_agent", "ua"))
    viewport_change = change_rate(("viewport", "viewport_size"))

    focus_events = [e for e in clean if _etype(e) in {"blur", "focus_loss", "focusout", "focus"}]
    focus_losses = sum(1 for e in focus_events if _etype(e) != "focus")
    focus_loss_rate = focus_losses / len(focus_events) if focus_events else 0.0
    paste_events = sum(1 for e in clean if _etype(e) == "paste")
    paste_rate = paste_events / len(keydowns) if keydowns else 0.0

    context = [
        float(tod_sin), float(tod_cos), float(is_weekend),
        float(ip_change), float(asn_change), float(ua_change), float(viewport_change),
        float(focus_loss_rate), float(paste_rate),
    ]

    result = [float(v) for v in (keystroke + mouse + context)]
    if len(result) != 58:
        raise AssertionError(f"Feature vector must contain 58 values; got {len(result)}")
    return result


extract_features.last_sparse_notes = []
