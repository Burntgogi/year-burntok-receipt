/* aiyear render kernel — shared by web.html and poster.html (inlined by builder.py).
   DOM-safe only: elements are built with h()/s() and text is assigned via textContent. */
var AIYEAR = (function () {
  "use strict";

  /* ------------------------------------------------------------------ DOM builders */
  var SVG_NS = "http://www.w3.org/2000/svg";

  function setAttrs(node, attrs, isSvg) {
    if (!attrs) return node;
    Object.keys(attrs).forEach(function (k) {
      var v = attrs[k];
      if (v === null || v === undefined || v === false) return;
      if (k === "class") {
        if (isSvg) node.setAttribute("class", String(v));
        else node.className = String(v);
      } else if (k === "text") {
        node.textContent = String(v);
      } else if (k === "style" && typeof v === "object") {
        Object.keys(v).forEach(function (p) {
          if (v[p] !== null && v[p] !== undefined) node.style.setProperty(p, String(v[p]));
        });
      } else if (k === "dataset" && typeof v === "object") {
        Object.keys(v).forEach(function (dk) { node.dataset[dk] = String(v[dk]); });
      } else if (k.slice(0, 2) === "on" && typeof v === "function") {
        node.addEventListener(k.slice(2), v);
      } else {
        node.setAttribute(k, v === true ? "" : String(v));
      }
    });
    return node;
  }

  function append(node, kids) {
    kids.forEach(function (c) {
      if (c === null || c === undefined || c === false) return;
      if (Array.isArray(c)) { append(node, c); return; }
      if (typeof c === "object" && c.nodeType) { node.appendChild(c); return; }
      node.appendChild(document.createTextNode(String(c)));
    });
    return node;
  }

  /** HTML element builder: h("div", {class:"x"}, "text", childNode, [more]) */
  function h(tag, attrs) {
    var node = document.createElement(tag);
    setAttrs(node, attrs, false);
    return append(node, Array.prototype.slice.call(arguments, 2));
  }

  /** SVG element builder: s("circle", {cx:1, cy:2, r:3}) */
  function s(tag, attrs) {
    var node = document.createElementNS(SVG_NS, tag);
    setAttrs(node, attrs, true);
    return append(node, Array.prototype.slice.call(arguments, 2));
  }

  /** Replace a container's children (DOM-safe). */
  function fill(node) {
    node.replaceChildren();
    return append(node, Array.prototype.slice.call(arguments, 1));
  }

  /* ------------------------------------------------------------------ i18n */
  var I18N = {
    ko: {
      locale: "ko-KR",
      brand: "AI 연말결산",
      annual: "AI 연간 결산",
      as_of: "기준일",
      nav_activity: "01 활동", nav_tokens: "02 토큰", nav_harness: "03 하네스·모델", nav_craft: "04 프로덕션·스킬", nav_colophon: "05 판권",
      theme_paper: "Paper", theme_ink: "Ink", theme_system: "System",
      hero_kicker: "{y} 누적 토큰 · Total tokens",
      tokens_word: "TOKENS",
      mode_measured_only: "로컬 세션 기록 {n}건에서 직접 측정한 토큰입니다",
      mode_disjoint_combined: "공식 대시보드 표시값 {o}과 겹치지 않는 로컬 실측 {l}을 합산한 근삿값입니다",
      mode_juxtaposed: "로컬 실측 기준이며, 공식 대시보드 값 {o}은 집계 범위가 겹쳐 따로 표기합니다",
      hero_io: "캐시 적중 {c} · 입력 {i} · 출력 {o}",
      raw_tokens: "{n} 토큰",
      prof_line1: "{e}일 중 {a}일 활동했고,",
      prof_line2: "하네스 {h}종에서 세션 {n}건(주연 {m} · 서브 {s})을 열어",
      prof_line3: "프로덕션 {p}개를 굴렸습니다.",
      k_sessions: "연간 세션", k_active: "활동일", k_streak: "최장 연속", k_cache: "캐시 적중", k_peak: "단일 최대", k_prod: "프로덕션",
      k_longest: "최장 작업",
      u_day: "일", u_count: "개", u_case: "건", u_times: "회", u_kind: "종", u_session: "세션",
      act_title: "{d}-Day Activity", act_sub: "{e}일 경과 · 활동 {a}일",
      legend_low: "적음", legend_high: "많음",
      wd_short: ["월", "화", "수", "목", "금", "토", "일"],
      peak_month: "{m}월 {n} 세션 — 월간 최다", peak_day: "최다일 {d} · {n} 세션",
      peak_month_tok: "{m}월 {n} — 월간 최다", peak_day_tok: "최다일 {d} · {n}",
      month_label: "{m}월",
      hourly_title: "시간대별 세션 · {tz}", hourly_peak: "{h}시 최다 {n}건",
      tok_title: "Token Composition", tok_sub: "{t} = 100%",
      tok_magnify: "{l} {t} · {p} ↓ 확대",
      tok_tail: "나머지 {k}개 구간",
      tok_info: "→ {n}세션 · 캐시 적중 {c} · 입력 {i} · 출력 {o}",
      tok_scope_all: "전체", tok_scope_tail: "확대 구간 {t} = 100%",
      src_hero: "토큰 출처", src_harness: "하네스별 실측", src_io: "입출력 구성",
      io_fresh: "신규 입력", io_cached: "캐시 읽기", io_output: "출력", io_other: "출력 외 추론",
      seg_measured: "로컬 실측", seg_official: "공식 대시보드",
      har_title: "Harnesses & Agent Ratio", leg_total: "전체", leg_main: "주연",
      main_word: "주연", sub_word: "서브에이전트",
      sub_share: "서브 비중 {p} · 주연당 {r}건",
      mod_title: "Top Models & Families", mod_meta: "{n}종 · 토큰",
      fam_other: "기타",
      prod_title: "Top Productions", prod_meta: "{n}개 · 세션 · 비식별", prod_meta_priv: "{n}개 · 세션",
      sk_title: "Top Skills & Speed Tiers", sk_meta: "{n}회 호출",
      tiers_unit: "세션 기준 · 아래는 이벤트 수",
      tier_ev: "이벤트 {n}",
      colo: "집계 {p} ({tz}) · 수집된 로컬·가져온 로그 기준(삭제 로그·미연결 기기·웹/클라우드 제외) · 단일 시간대 · 프로젝트명 비식별",
      colo_priv: "집계 {p} ({tz}) · 수집된 로컬·가져온 로그 기준(삭제 로그·미연결 기기·웹/클라우드 제외) · 개인판 — 공개 금지",
      none: "기록 없음",
      /* web */
      sec_activity: "Activity Matrix", sec_tokens: "Token Architecture", sec_harness: "Harnesses, Models & Velocity", sec_craft: "Productions & Craft", sec_colophon: "Colophon & Export",
      act_h: "{d}일, {n}개의 세션",
      act_dek: "점 하나가 하루입니다. 세션이 기록된 날은 {a}일, 가장 뜨거웠던 달은 {mn}({mv}), 가장 바빴던 날은 {pd}({pn})입니다.",
      view_daily: "일별", view_weekly: "주간", view_cum: "누적",
      legend_range: "하루 {lo}건 미만 → {hi}건 이상",
      legend_rank: "활동일 {n}일 · 순위 구간",
      week_caption: "연초부터 7일씩 · {w}주 · 주간 최다 {n}세션",
      cum_caption: "누적 세션 · {n}건",
      month_hint: "월을 선택하면 해당 월의 일별 활동만 강조합니다.",
      month_stat: "{mn} · {n}세션 · 전체의 {p} · 활동 {a}일 · 토큰 {t}",
      show_all: "전체 보기 ×",
      tip_sessions: "세션", tip_main: "주연 세션", tip_tokens: "토큰", tip_events: "이벤트", tip_future: "기준일 이후",
      tip_cum: "누적 세션", tip_today: "당일", tip_progress: "진행률", tip_active: "활동일", tip_share: "비중",
      hr_k: "Hour · {tz}", hr_h: "{h}시가 가장 붐볐다", hr_note: "{h}시 {n}세션. 새벽 00–05시 세션 비중 {p}.",
      wd_k: "Weekday · {tz}", wd_h: "{w}요일에 가장 많이 시작했다", wd_note: "{w}요일 {n}세션 · 전체의 {p}",
      wd_long: ["월", "화", "수", "목", "금", "토", "일"],
      act_note: "점 색은 활동일의 {metric} 분위수(25·50·75·90%: {th})로 5단계를 나눴습니다. 활동일이 5일 미만이거나 값이 5종 미만이면 순위로 나눕니다. 빈 원은 활동 없는 날, 점선 원은 기준일({asof}) 이후입니다. 모든 일·월·요일·시간 통계는 {tz} 단일 시간대에서 파생했습니다.",
      metric_sessions: "세션 수", metric_tokens: "토큰",
      tk_h: "{t} 토큰의 해부",
      tk_dek_mag: "가장 큰 구간 {l}이 {p}를 차지합니다. 아래 리본은 나머지 {r}를 100%로 펼쳐 하네스별 구성을 보여 줍니다.",
      tk_dek: "구간에 마우스를 올리거나 표에서 하네스를 고르면 입력·캐시·출력·추론 구성이 바뀝니다.",
      rib_hint: "구간 또는 표에서 선택 · 클릭으로 고정",
      th_name: "하네스", th_tokens: "토큰", th_share: "비중", th_cache: "캐시", total: "합계",
      all_label: "전체",
      st_cache: "캐시 적중률", st_input: "입력", st_output: "출력", st_reason: "추론",
      st_cache_n: "{n} 캐시 읽기", st_tok_n: "{n} 토큰",
      hn_h: "하네스 {h}종, 모델 {m}종",
      hn_dek: "세션 {n}건 중 주연 {m}건, 서브에이전트 {s}건. 기준을 바꾸면 하네스 순위가 어떻게 달라지는지 확인하세요.",
      hl_all: "전체 세션", hl_main: "주연 세션", hl_tok: "토큰",
      hl_h: "하네스 {n}종 · {t}",
      kinds_h: "주연 vs 서브에이전트",
      insight: "주연 세션당 서브에이전트 세션 {r}건",
      md_h: "사용 모델 Top {n}",
      fam_h: "모델 계열",
      speed_h: "속도 모드 · Tiers",
      tier_priority: "Priority", tier_ultrafast: "Ultrafast", tier_fast: "Fast",
      tier_note: "세션 {s}건 · 이벤트 {e}회",
      cr_h: "{p}개의 프로덕션, {k}번의 스킬",
      cr_dek: "세션 상위 {n}개 프로젝트(공개판은 비식별)와 호출 상위 스킬입니다. 프로젝트를 열면 각 지표의 최댓값 대비 막대가 표시됩니다.",
      prod_k: "Productions", prod_sub: "정규화한 프로젝트 수. 공개판은 이름 길이까지 숨기도록 132px 고정 폭으로 가립니다.",
      sk_k: "Skill invocations", sk_sub: "고유 스킬 {u}종. 상위 {n}종이 전체 호출의 {p}를 차지합니다.", sk_sub_all: "고유 스킬 {u}종의 호출 전체입니다. 정렬을 바꿔 등장 세션 기준 순위와 비교해 보세요.",
      sort_sessions: "세션 순", sort_tokens: "토큰 순", sort_events: "이벤트 순",
      sort_calls: "호출 수", sort_ssess: "등장 세션",
      m_sessions: "세션", m_tokens: "토큰", m_events: "이벤트", m_days: "활동일", m_harness: "하네스", m_models: "모델",
      redacted: "비식별",
      co_h: "데이터 방법론과 포스터",
      method1: "집계 기간 — {p} ({tz}). 기준일 {asof}, 경과 {e}일 중 활동 {a}일, 최장 연속 {s}일.",
      method2: "수집 범위와 토큰 — 수집된 로컬·가져온 세션 기록에서 이벤트 단위로 측정한 {t}({n}토큰). 삭제된 로그, 미연결 기기, 웹·클라우드 실행분은 제외되며 공식 대시보드 값은 겹침이 없을 때만 합산합니다.",
      method3: "세션·하네스 — 하네스 {h}종에서 세션 {n}건(주연 {m} · 서브 {s}). 포크·재개로 중복된 이벤트는 가장 이른 세션에만 귀속했습니다.",
      method4: "공개 검증 — 양성 토큰 검증·비간섭 검사·카나리아/경로/주소 스캔을 모두 통과한 결과만 공개판으로 승격했습니다. 외부 네트워크 요청 0건.",
      poster_cap: "poster.png · 1600×2000 · 4:5",
      poster_dl: "포스터 PNG 저장 ↓",
      poster_none: "PNG를 생성할 브라우저가 없어 포스터 미리보기를 건너뛰었습니다.",
      lang_btn: "EN",
      private_bar: "개인판 — 실제 프로젝트명 포함 — 공개 금지",
      cover_split1: "캐시 적중률 — 입력 {i} · 출력 {o}",
      cover_split2: "프로덕션 — 정규화한 프로젝트 수",
      cover_split3: "스킬 호출 — 고유 스킬 {u}종",
      tok_scale_l: "전체 {t}", tok_scale_r: "확대 구간 {t} · 전체의 {p}",
      ann_month: "월간 최다", ann_day: "최다일", hour_fmt: "{h}시",
      a_sections: "섹션", a_lang: "Switch to English", a_lang_code: "en", a_theme: "테마", a_key: "핵심 지표", a_view: "보기 전환",
      a_month: "월별 활동 선택", a_basis: "순위 기준"
    },
    en: {
      locale: "en-US",
      brand: "AI Year in Review",
      annual: "AI Annual Report",
      as_of: "As of",
      nav_activity: "01 Activity", nav_tokens: "02 Tokens", nav_harness: "03 Harnesses", nav_craft: "04 Craft", nav_colophon: "05 Colophon",
      theme_paper: "Paper", theme_ink: "Ink", theme_system: "System",
      hero_kicker: "{y} total tokens",
      tokens_word: "TOKENS",
      mode_measured_only: "Measured directly from {n} local session logs",
      mode_disjoint_combined: "Official dashboard {o} plus non-overlapping local measurement {l} (approximate)",
      mode_juxtaposed: "Local measurement; the official dashboard figure {o} overlaps and is shown separately",
      hero_io: "Cache hit {c} · input {i} · output {o}",
      raw_tokens: "{n} tokens",
      prof_line1: "Active on {a} of {e} days,",
      prof_line2: "{n} sessions across {h} harnesses ({m} main · {s} sub),",
      prof_line3: "shipping {p} productions.",
      k_sessions: "Sessions", k_active: "Active days", k_streak: "Longest streak", k_cache: "Cache hit", k_peak: "Peak session", k_prod: "Productions",
      k_longest: "Longest run",
      u_day: "d", u_count: "", u_case: "", u_times: "", u_kind: "", u_session: "sessions",
      act_title: "{d}-Day Activity", act_sub: "{e} days elapsed · {a} active",
      legend_low: "Less", legend_high: "More",
      wd_short: ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
      peak_month: "{mn} · {n} sessions — busiest month", peak_day: "Peak day {d} · {n} sessions",
      peak_month_tok: "{mn} · {n} — busiest month", peak_day_tok: "Peak day {d} · {n}",
      month_label: "{mn}",
      hourly_title: "Sessions by hour · {tz}", hourly_peak: "Peak {h}h · {n}",
      tok_title: "Token Composition", tok_sub: "{t} = 100%",
      tok_magnify: "{l} {t} · {p} ↓ zoom",
      tok_tail: "{k} remaining segments",
      tok_info: "→ {n} sessions · cache hit {c} · input {i} · output {o}",
      tok_scope_all: "All", tok_scope_tail: "Zoomed range {t} = 100%",
      src_hero: "Token sources", src_harness: "Measured by harness", src_io: "I/O composition",
      io_fresh: "Fresh input", io_cached: "Cache read", io_output: "Output", io_other: "Extra reasoning",
      seg_measured: "Local measured", seg_official: "Official dashboard",
      har_title: "Harnesses & Agent Ratio", leg_total: "All", leg_main: "Main",
      main_word: "Main", sub_word: "Sub-agent",
      sub_share: "Sub share {p} · {r} per main",
      mod_title: "Top Models & Families", mod_meta: "{n} models · tokens",
      fam_other: "Other",
      prod_title: "Top Productions", prod_meta: "{n} total · sessions · redacted", prod_meta_priv: "{n} total · sessions",
      sk_title: "Top Skills & Speed Tiers", sk_meta: "{n} calls",
      tiers_unit: "sessions · events below",
      tier_ev: "{n} events",
      colo: "Period {p} ({tz}) · collected local & imported logs only (excludes deleted logs, unlinked devices & web/cloud) · single-timezone · projects redacted",
      colo_priv: "Period {p} ({tz}) · collected local & imported logs only (excludes deleted logs, unlinked devices & web/cloud) · private edition — do not publish",
      none: "No records",
      sec_activity: "Activity Matrix", sec_tokens: "Token Architecture", sec_harness: "Harnesses, Models & Velocity", sec_craft: "Productions & Craft", sec_colophon: "Colophon & Export",
      act_h: "{d} days, {n} sessions",
      act_dek: "Each dot is a day. {a} days carry sessions; the busiest month was {mn} ({mv}) and the busiest day {pd} ({pn}).",
      view_daily: "Daily", view_weekly: "Weekly", view_cum: "Cumulative",
      legend_range: "under {lo}/day → {hi}+",
      legend_rank: "{n} active days · rank bins",
      week_caption: "7-day blocks from Jan 1 · {w} weeks · peak {n} sessions",
      cum_caption: "Cumulative sessions · {n}",
      month_hint: "Pick a month to highlight its days.",
      month_stat: "{mn} · {n} sessions · {p} of total · {a} active days · {t} tokens",
      show_all: "Show all ×",
      tip_sessions: "Sessions", tip_main: "Main sessions", tip_tokens: "Tokens", tip_events: "Events", tip_future: "After as-of date",
      tip_cum: "Cumulative", tip_today: "That day", tip_progress: "Progress", tip_active: "Active days", tip_share: "Share",
      hr_k: "Hour · {tz}", hr_h: "{h}h was the busiest hour", hr_note: "{n} sessions at {h}h. Night share (00–05h) {p}.",
      wd_k: "Weekday · {tz}", wd_h: "{w} started the most sessions", wd_note: "{w} · {n} sessions · {p} of total",
      wd_long: ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"],
      act_note: "Dot colour bins active days by {metric} quantiles (25·50·75·90%: {th}); with fewer than 5 active days or 5 distinct values, bins fall back to rank. Hollow rings are idle days, dashed rings fall after the as-of date ({asof}). Every daily, monthly, weekday and hourly series derives from a single timezone ({tz}).",
      metric_sessions: "session", metric_tokens: "token",
      tk_h: "Anatomy of {t} tokens",
      tk_dek_mag: "{l} alone holds {p}. The lower ribbon rescales the remaining {r} to 100%.",
      tk_dek: "Hover a segment or pick a harness in the table to see its input, cache, output and reasoning mix.",
      rib_hint: "Select a segment or row · click to pin",
      th_name: "Harness", th_tokens: "Tokens", th_share: "Share", th_cache: "Cache", total: "Total",
      all_label: "All",
      st_cache: "Cache hit", st_input: "Input", st_output: "Output", st_reason: "Reasoning",
      st_cache_n: "{n} cache reads", st_tok_n: "{n} tokens",
      hn_h: "{h} harnesses, {m} models",
      hn_dek: "{n} sessions: {m} main, {s} sub-agent. Switch the basis to watch the harness ranking reshuffle.",
      hl_all: "All sessions", hl_main: "Main sessions", hl_tok: "Tokens",
      hl_h: "{n} harnesses · {t}",
      kinds_h: "Main vs sub-agent",
      insight: "{r} sub-agent sessions per main session",
      md_h: "Top {n} models",
      fam_h: "Model families",
      speed_h: "Speed modes · Tiers",
      tier_priority: "Priority", tier_ultrafast: "Ultrafast", tier_fast: "Fast",
      tier_note: "{s} sessions · {e} events",
      cr_h: "{p} productions, {k} skill calls",
      cr_dek: "Top projects by sessions (redacted in the public edition) and top skills. Open a project to compare each metric against the leader.",
      prod_k: "Productions", prod_sub: "Normalised project count. Public names are masked by a fixed 132px bar so even name length stays hidden.",
      sk_k: "Skill invocations", sk_sub: "{u} unique skills. The top {n} account for {p} of calls.", sk_sub_all: "All calls across {u} unique skills. Switch the sort to compare by sessions.",
      sort_sessions: "Sessions", sort_tokens: "Tokens", sort_events: "Events",
      sort_calls: "Calls", sort_ssess: "Sessions",
      m_sessions: "Sessions", m_tokens: "Tokens", m_events: "Events", m_days: "Active days", m_harness: "Harnesses", m_models: "Models",
      redacted: "redacted",
      co_h: "Methodology & poster",
      method1: "Period — {p} ({tz}). As of {asof}: {a} active of {e} elapsed days, longest streak {s} days.",
      method2: "Scope & tokens — {t} ({n} tokens) measured per event from collected local and imported session logs. Deleted logs, unlinked devices, and web/cloud runs are excluded; official dashboard figures are summed only when provably disjoint.",
      method3: "Sessions & harnesses — {n} sessions across {h} harnesses ({m} main · {s} sub). Events duplicated by forks or resumes stay with the earliest session.",
      method4: "Public gate — only output passing positive token verification, non-interference and canary/path/address scans is promoted. Zero external requests.",
      poster_cap: "poster.png · 1600×2000 · 4:5",
      poster_dl: "Save poster PNG ↓",
      poster_none: "No browser was available to render the PNG poster.",
      lang_btn: "한",
      private_bar: "PRIVATE EDITION — REAL PROJECT NAMES — DO NOT PUBLISH",
      cover_split1: "Cache hit rate — input {i} · output {o}",
      cover_split2: "Productions — normalised project count",
      cover_split3: "Skill calls — {u} unique skills",
      tok_scale_l: "Total {t}", tok_scale_r: "Zoomed range {t} · {p} of total",
      ann_month: "busiest month", ann_day: "peak day", hour_fmt: "{h}h",
      a_sections: "Sections", a_lang: "한국어로 보기", a_lang_code: "ko", a_theme: "Theme", a_key: "Key figures", a_view: "View",
      a_month: "Pick a month", a_basis: "Ranking basis"
    }
  };
  var MONTHS_EN = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

  var lang = "ko";
  function setLang(l) { lang = I18N[l] ? l : "ko"; return lang; }
  function getLang() { return lang; }

  /** Translate key with {placeholder} substitution. Arrays are returned as-is. */
  function t(key, vars) {
    var dict = I18N[lang] || I18N.ko;
    var raw = Object.prototype.hasOwnProperty.call(dict, key) ? dict[key] : I18N.ko[key];
    if (raw === undefined) return key;
    if (Array.isArray(raw)) return raw;
    if (!vars) return raw;
    return String(raw).replace(/\{(\w+)\}/g, function (m, k) {
      return Object.prototype.hasOwnProperty.call(vars, k) ? String(vars[k]) : m;
    });
  }

  /* ------------------------------------------------------------------ number formats */
  function loc() { return (I18N[lang] || I18N.ko).locale; }
  function num(n) { return Number(n || 0).toLocaleString(loc()); }
  function fx(n, d) { return Number(n || 0).toLocaleString(loc(), { minimumFractionDigits: d, maximumFractionDigits: d }); }
  function pct(a, b, d) {
    if (d === undefined) d = 1;
    if (!b) return fx(0, d) + "%";
    var v = (a / b) * 100, step = Math.pow(10, -d);
    /* a positive share never rounds down to a misleading "0%" */
    if (v > 0 && v < step / 2) return "<" + fx(step, d) + "%";
    return fx(v, d) + "%";
  }
  function pad2(n) { return String(n).padStart(2, "0"); }

  /** Split a token count into a display value and unit: ko 억/만, en B/M/K. */
  function tokParts(n, forceUnit) {
    n = Number(n || 0);
    var a = Math.abs(n);
    if (lang === "ko") {
      var u = forceUnit || (a >= 1e8 ? "억" : a >= 1e4 ? "만" : "");
      if (u === "억") { var e = n / 1e8; return { v: fx(e, e < 1 ? 2 : 1), u: "억" }; }
      if (u === "만") { var m = n / 1e4; return { v: fx(m, m < 100 ? 1 : 0), u: "만" }; }
      return { v: num(n), u: "" };
    }
    var ue = forceUnit || (a >= 1e9 ? "B" : a >= 1e6 ? "M" : a >= 1e3 ? "K" : "");
    var div = { B: 1e9, M: 1e6, K: 1e3 }[ue];
    if (div) { var x = n / div; return { v: fx(x, x < 10 ? 2 : 1), u: ue }; }
    return { v: num(n), u: "" };
  }
  function tok(n, forceUnit) { var p = tokParts(n, forceUnit); return p.v + p.u; }
  /** Unit that keeps a column of token values comparable (decided by the column maximum). */
  function tokUnit(max) {
    var a = Math.abs(Number(max || 0));
    if (lang === "ko") return a >= 1e8 ? "억" : a >= 1e4 ? "만" : "";
    return a >= 1e9 ? "B" : a >= 1e6 ? "M" : a >= 1e3 ? "K" : "";
  }
  /** A token value inside a unified-unit column. Values under a tenth of the column unit would print as
      "0.03억"/"0.00B", so they fall back to their own natural unit and are flagged `minor` for lighter styling. */
  function tokCol(n, unit) {
    n = Number(n || 0);
    var div = { "억": 1e8, "만": 1e4, B: 1e9, M: 1e6, K: 1e3 }[unit];
    if (!div || n === 0 || Math.abs(n) / div >= 0.1) return { text: tok(n, unit || undefined), minor: false };
    return { text: tok(n), minor: true };
  }
  /** The alternate-system token string used under the hero (ko → B, en → 억 omitted). */
  function tokAlt(n) {
    var saved = lang;
    lang = "en";
    var p = tokParts(n);
    lang = saved;
    return "~" + p.v + p.u;
  }

  function duration(sec) {
    sec = Math.max(0, Math.round(Number(sec || 0)));
    var d = Math.floor(sec / 86400), hh = Math.floor((sec % 86400) / 3600), mm = Math.floor((sec % 3600) / 60);
    if (lang === "ko") {
      if (d) return d + "일 " + hh + "시간";
      if (hh) return hh + "시간 " + mm + "분";
      return mm + "분";
    }
    if (d) return d + "d " + hh + "h";
    if (hh) return hh + "h " + mm + "m";
    return mm + "m";
  }

  function dotDate(iso) { return String(iso || "").replace(/-/g, "."); }
  function monthName(m0) { return lang === "ko" ? (m0 + 1) + "월" : MONTHS_EN[m0]; }

  function tzShort(tz) {
    var map = { "Asia/Seoul": "KST", "Asia/Tokyo": "JST", "UTC": "UTC", "Etc/UTC": "UTC" };
    return map[tz] || String(tz || "UTC");
  }

  /* ------------------------------------------------------------------ calendar geometry */
  /** Monday-first calendar with a startDow offset so every date lands on its true weekday row. */
  function calendar(year, daily, asOf) {
    var jan1 = Date.UTC(year, 0, 1);
    var startDow = (new Date(jan1).getUTCDay() + 6) % 7; // Mon=0 .. Sun=6
    var len = Math.round((Date.UTC(year + 1, 0, 1) - jan1) / 864e5);
    var byDate = {};
    (daily || []).forEach(function (d) { byDate[d.date] = d; });
    var cells = [];
    for (var i = 0; i < len; i++) {
      var dt = new Date(jan1 + i * 864e5);
      var iso = dt.toISOString().slice(0, 10);
      var k = i + startDow;
      cells.push({
        i: i, iso: iso, month: dt.getUTCMonth(), dom: dt.getUTCDate(), dow: k % 7,
        col: Math.floor(k / 7), row: k % 7, rec: byDate[iso] || null,
        future: !!asOf && iso > asOf
      });
    }
    var nCols = cells.length ? cells[cells.length - 1].col + 1 : 0;
    var monthCols = [];
    for (var m = 0; m < 12; m++) {
      var first = cells.find(function (c) { return c.month === m && c.dom === 1; });
      monthCols.push(first ? first.col : 0);
    }
    return { year: year, startDow: startDow, len: len, cells: cells, nCols: nCols, monthCols: monthCols };
  }

  function elapsedDays(year, asOf) {
    if (!asOf) return 0;
    var p = String(asOf).split("-").map(Number);
    return Math.round((Date.UTC(p[0], p[1] - 1, p[2]) - Date.UTC(year, 0, 1)) / 864e5) + 1;
  }

  /** Single activity metric: sessions, falling back to tokens when no sessions exist at all. */
  function activityMetric(daily) {
    return (daily || []).some(function (d) { return Number(d.sessions) > 0; }) ? "sessions" : "tokens";
  }

  /** Five-step bins from active-day quantiles (25/50/75/90%); rank fallback for <5 days or <5 distinct values. */
  function quantileBins(values) {
    var nz = (values || []).map(Number).filter(function (v) { return v > 0; }).sort(function (a, b) { return a - b; });
    var distinct = nz.filter(function (v, i) { return i === 0 || v !== nz[i - 1]; });
    if (!nz.length) return { mode: "empty", th: [], bin: function () { return 0; } };
    if (nz.length < 5 || distinct.length < 5) {
      var nd = distinct.length;
      return {
        mode: "rank", th: distinct.slice(),
        bin: function (v) {
          v = Number(v);
          if (!(v > 0)) return 0;
          if (nd === 1) return 3;
          var r = 0;
          while (r < nd - 1 && distinct[r + 1] <= v) r++;
          return 1 + Math.round((r / (nd - 1)) * 4);
        }
      };
    }
    var q = function (p) { return nz[Math.min(nz.length - 1, Math.floor(nz.length * p))]; };
    var th = [q(0.25), q(0.5), q(0.75), q(0.9)];
    return {
      mode: "quantile", th: th,
      bin: function (v) {
        v = Number(v);
        if (!(v > 0)) return 0;
        return v < th[0] ? 1 : v < th[1] ? 2 : v < th[2] ? 3 : v < th[3] ? 4 : 5;
      }
    };
  }

  /* ------------------------------------------------------------------ token ribbon */
  function heroSegLabel(seg) {
    return String(seg.provenance || "").indexOf("official") === 0 ? t("seg_official") : t("seg_measured");
  }

  /** Level-1 segments (hero ≥2 → harnesses ≥2 → I/O) plus a level-2 zoom when the largest segment ≥ 60%. */
  function ribbon(D) {
    var segs = [];
    var source = "io";
    var hero = (D.hero && D.hero.segments) || [];
    var hs = (D.harnesses || []).filter(function (x) { return Number(x.tokens) > 0; });
    if (hero.filter(function (x) { return Number(x.tokens) > 0; }).length >= 2) {
      source = "hero";
      segs = hero.map(function (x, i) {
        return { id: "seg" + i, label: heroSegLabel(x), tokens: Number(x.tokens), style: x.style };
      });
    } else if (hs.length >= 2) {
      source = "harness";
      segs = hs.slice().sort(function (a, b) { return b.tokens - a.tokens; }).map(function (x) {
        return { id: "h-" + x.harness, label: x.label, tokens: Number(x.tokens), harness: x };
      });
    } else {
      var S = D.summary || {};
      var input = Number(S.tokens_input || 0), cached = Math.min(Number(S.tokens_cached || 0), input);
      var other = S.tokens_other !== undefined ? Number(S.tokens_other) :
        Number(S.tokens_measured || 0) - input - Number(S.tokens_output || 0);
      segs = [
        { id: "io-fresh", label: t("io_fresh"), tokens: input - cached },
        { id: "io-cached", label: t("io_cached"), tokens: cached },
        { id: "io-out", label: t("io_output"), tokens: Number(S.tokens_output || 0) },
        { id: "io-other", label: t("io_other"), tokens: other }
      ];
    }
    segs = segs.filter(function (x) { return x.tokens > 0; });
    if (source !== "hero") segs.sort(function (a, b) { return b.tokens - a.tokens; });
    var total = segs.reduce(function (a, x) { return a + x.tokens; }, 0);
    var headIdx = 0;
    segs.forEach(function (x, i) { if (x.tokens > segs[headIdx].tokens) headIdx = i; });
    var head = segs[headIdx];
    var magnify = !!head && total > 0 && head.tokens / total >= 0.6 && segs.length >= 2;
    var tail = magnify ? segs.filter(function (x, i) { return i !== headIdx; }) : [];
    var tailTotal = tail.reduce(function (a, x) { return a + x.tokens; }, 0);
    return { source: source, segs: segs, total: total, head: head, headIdx: headIdx, magnify: magnify, tail: tail, tailTotal: tailTotal };
  }

  /* ------------------------------------------------------------------ model families */
  function family(name) {
    var n = String(name || "").toLowerCase();
    var m;
    if (n.indexOf("other-model") === 0) return "other";
    if ((m = n.match(/^gpt-(\d+)/))) return "GPT-" + m[1];
    if (/^o\d/.test(n)) return "OpenAI o";
    if (n.indexOf("claude") === 0) return "Claude";
    if (n.indexOf("gemini") === 0) return "Gemini";
    if (n.indexOf("qwen") === 0) return "Qwen";
    if (n.indexOf("deepseek") === 0) return "DeepSeek";
    if (n.indexOf("glm") === 0) return "GLM";
    if (n.indexOf("grok") === 0) return "Grok";
    if (n.indexOf("codex") === 0) return "Codex";
    if (n.indexOf("llama") === 0) return "Llama";
    if (n.indexOf("mistral") === 0 || n.indexOf("codestral") === 0) return "Mistral";
    return "other";
  }

  /** Aggregate models into at most `cap` families (+ other), by tokens. Tail tokens join "other". */
  function families(models, tailTokens, cap) {
    cap = cap || 6;
    var agg = {};
    (models || []).forEach(function (m) {
      var f = family(m.model);
      agg[f] = (agg[f] || 0) + Number(m.tokens || 0);
    });
    var other = (agg.other || 0) + Number(tailTokens || 0);
    delete agg.other;
    var list = Object.keys(agg).map(function (k) { return { name: k, tokens: agg[k] }; })
      .sort(function (a, b) { return b.tokens - a.tokens; });
    if (list.length > cap) {
      list.slice(cap).forEach(function (x) { other += x.tokens; });
      list = list.slice(0, cap);
    }
    if (other > 0) list.push({ name: t("fam_other"), tokens: other, other: true });
    return list;
  }

  /* ------------------------------------------------------------------ misc */
  function monogram(name) {
    var str = String(name || "").trim();
    if (!str) return "·";
    try {
      if (typeof Intl !== "undefined" && Intl.Segmenter) {
        var it = new Intl.Segmenter(undefined, { granularity: "grapheme" }).segment(str)[Symbol.iterator]().next();
        if (!it.done) return it.value.segment.toUpperCase();
      }
    } catch (e) { /* fall through */ }
    return Array.from(str)[0].toUpperCase();
  }

  function argmax(arr, key) {
    var best = -1, bv = -Infinity;
    (arr || []).forEach(function (x, i) {
      var v = key ? Number(x[key]) : Number(x);
      if (v > bv) { bv = v; best = i; }
    });
    return best;
  }

  function sum(arr, key) {
    return (arr || []).reduce(function (a, x) { var v = Number(key ? x[key] : x); return a + (isFinite(v) ? v : 0); }, 0);
  }

  function readData() {
    var node = document.getElementById("aiyear-data");
    return JSON.parse(node.textContent);
  }

  return {
    h: h, s: s, fill: fill, I18N: I18N, setLang: setLang, getLang: getLang, t: t,
    num: num, fx: fx, pct: pct, pad2: pad2, tokParts: tokParts, tok: tok, tokUnit: tokUnit, tokCol: tokCol, tokAlt: tokAlt,
    duration: duration, dotDate: dotDate, monthName: monthName, tzShort: tzShort,
    calendar: calendar, elapsedDays: elapsedDays, activityMetric: activityMetric, quantileBins: quantileBins,
    ribbon: ribbon, family: family, families: families, monogram: monogram, argmax: argmax, sum: sum, readData: readData
  };
})();
if (typeof module !== "undefined" && module.exports) { module.exports = AIYEAR; }
