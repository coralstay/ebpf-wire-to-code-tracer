(function () {
  "use strict";

  const SAFE_GIF_PATH_RE = /^assets\/gifs\/[a-z0-9][a-z0-9._-]*\.gif$/;
  const SAFE_GITHUB_URL_PREFIX = "https://github.com/coralstay/ebpf-wire-to-code-tracer/";
  const DEFAULT_DOC_GITHUB_URL = SAFE_GITHUB_URL_PREFIX + "blob/main/docs/README.md";
  const LAB_PAGE_SIZE = 15;

  const state = {
    dataset: null,
    activeScenarioCat: "all",
    activeProtoTier: "all",
    protoQuery: "",
    labQuery: "",
    labPage: 0,
    filteredLabs: [],
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clearChildren(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function isSafeGifPath(path) {
    return typeof path === "string" && SAFE_GIF_PATH_RE.test(path);
  }

  function isSafeRepoUrl(url) {
    if (typeof url !== "string" || url.indexOf("\\") !== -1) {
      return false;
    }
    try {
      const parsed = new URL(url);
      if (parsed.protocol !== "https:" || parsed.origin !== "https://github.com") {
        return false;
      }
      return (
        parsed.pathname === "/coralstay/ebpf-wire-to-code-tracer" ||
        parsed.pathname.indexOf("/coralstay/ebpf-wire-to-code-tracer/") === 0
      );
    } catch (_err) {
      return false;
    }
  }

  function setText(id, value) {
    const node = document.getElementById(id);
    if (node) {
      node.textContent = String(value);
    }
  }

  function bindCopyButton(button, textToCopy) {
    const orig = button.textContent;
    let resetTimer = null;
    button.addEventListener("click", function () {
      const done = function () {
        button.textContent = "복사됨";
        if (resetTimer !== null) {
          window.clearTimeout(resetTimer);
        }
        resetTimer = window.setTimeout(function () {
          button.textContent = orig;
          resetTimer = null;
        }, 1200);
      };
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        navigator.clipboard.writeText(textToCopy).then(done, done);
      } else {
        const area = document.createElement("textarea");
        area.value = textToCopy;
        area.setAttribute("readonly", "readonly");
        document.body.appendChild(area);
        area.select();
        try {
          document.execCommand("copy");
        } catch (_err) {
          // Ignore fallback clipboard restriction.
        }
        document.body.removeChild(area);
        done();
      }
    });
  }

  function appendCommandBar(parent, commandText, captionText) {
    if (captionText) {
      parent.appendChild(el("div", "cmd-label", captionText));
    }
    const bar = el("div", "cmd-bar");
    bar.appendChild(el("code", "", commandText));
    const copyBtn = el("button", "btn-copy", "복사");
    copyBtn.type = "button";
    bindCopyButton(copyBtn, commandText);
    bar.appendChild(copyBtn);
    parent.appendChild(bar);
  }

  function createSafeExternalLink(href, label, className) {
    const link = el("a", className || "inline-link", label);
    if (isSafeRepoUrl(href)) {
      link.href = href;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
    }
    return link;
  }

  function openLightbox(title, gifPath) {
    const dialog = document.getElementById("gif-lightbox");
    const img = document.getElementById("lightbox-img");
    const titleNode = document.getElementById("lightbox-title");
    if (!dialog || !img || !titleNode || !isSafeGifPath(gifPath)) {
      return;
    }
    titleNode.textContent = title;
    img.src = gifPath;
    img.alt = title + " 실행 화면";
    if (typeof dialog.showModal === "function") {
      dialog.showModal();
    }
  }

  function resolveRelativeRepoPath(baseDocPath, targetHref) {
    const cleanTarget = String(targetHref || "").trim();
    if (!cleanTarget || cleanTarget.indexOf("#") === 0 || cleanTarget.indexOf("\\") !== -1) {
      return null;
    }
    if (/^[a-z][a-z0-9+.-]*:/i.test(cleanTarget) || cleanTarget.indexOf("//") === 0) {
      return null;
    }
    const hashPos = cleanTarget.indexOf("#");
    const relPathPart = hashPos === -1 ? cleanTarget : cleanTarget.slice(0, hashPos);
    const fragPart = hashPos === -1 ? "" : cleanTarget.slice(hashPos);
    const baseParts = String(baseDocPath || "docs/learning/01.md").split("/");
    baseParts.pop();
    const segments = baseParts.concat(relPathPart.split("/"));
    const resolved = [];
    for (let i = 0; i < segments.length; i += 1) {
      const seg = segments[i];
      if (!seg || seg === ".") {
        continue;
      }
      if (seg === "..") {
        if (resolved.length === 0) {
          return null;
        }
        resolved.pop();
      } else {
        resolved.push(seg);
      }
    }
    return { path: resolved.join("/"), fragment: fragPart };
  }

  function findLearningChapterByPath(repoRelPath) {
    const chapters = state.dataset && Array.isArray(state.dataset.learning_docs)
      ? state.dataset.learning_docs
      : [];
    for (let i = 0; i < chapters.length; i += 1) {
      if (chapters[i] && chapters[i].path === repoRelPath) {
        return chapters[i];
      }
    }
    const pillars = state.dataset && Array.isArray(state.dataset.reference_pillars)
      ? state.dataset.reference_pillars
      : [];
    for (let j = 0; j < pillars.length; j += 1) {
      if (pillars[j] && pillars[j].path === repoRelPath && pillars[j].markdown) {
        return pillars[j];
      }
    }
    return null;
  }

  function appendInlineMarkdown(parent, rawText, currentDocPath) {
    const text = String(rawText || "");
    const tokenRe = /(`[^`]+`|\*\*(?:`[^`]+`|\[(?:[^\[\]]|\[[^\]]*\])+\]\([^)\s]+\)|[^*`]+|\*(?!\*))+\*\*|\[((?:[^\[\]]|\[[^\]]*\])+)\]\(([^)\s]+)\)|\*(?!\s)(?:`[^`]+`|[^*`])+?(?<!\s)\*)/g;
    let lastIndex = 0;
    let match = tokenRe.exec(text);
    while (match !== null) {
      if (match.index > lastIndex) {
        parent.appendChild(document.createTextNode(text.slice(lastIndex, match.index)));
      }
      const token = match[0];
      if (token.charAt(0) === "`") {
        parent.appendChild(el("code", "", token.slice(1, -1)));
      } else if (token.indexOf("**") === 0) {
        const strongNode = document.createElement("strong");
        appendInlineMarkdown(strongNode, token.slice(2, -2), currentDocPath);
        parent.appendChild(strongNode);
      } else if (match[2] !== undefined && match[3] !== undefined) {
        const labelText = match[2];
        const hrefText = match[3];
        const resolved = resolveRelativeRepoPath(currentDocPath, hrefText);
        const siblingChapter = resolved ? findLearningChapterByPath(resolved.path) : null;
        if (siblingChapter) {
          const navBtn = el("button", "doc-chapter-link");
          navBtn.type = "button";
          appendInlineMarkdown(navBtn, labelText, currentDocPath);
          navBtn.addEventListener("click", function () {
            openDocReader(siblingChapter);
          });
          parent.appendChild(navBtn);
        } else if (resolved && resolved.path) {
          const ghHref = SAFE_GITHUB_URL_PREFIX + "blob/main/" + resolved.path + resolved.fragment;
          const link = el("a", "inline-link");
          link.href = ghHref;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          appendInlineMarkdown(link, labelText, currentDocPath);
          parent.appendChild(link);
        } else if (isSafeRepoUrl(hrefText)) {
          const extLink = el("a", "inline-link");
          extLink.href = hrefText;
          extLink.target = "_blank";
          extLink.rel = "noopener noreferrer";
          appendInlineMarkdown(extLink, labelText, currentDocPath);
          parent.appendChild(extLink);
        } else {
          appendInlineMarkdown(parent, labelText, currentDocPath);
        }
      } else {
        const emNode = document.createElement("em");
        appendInlineMarkdown(emNode, token.slice(1, -1), currentDocPath);
        parent.appendChild(emNode);
      }
      lastIndex = tokenRe.lastIndex;
      match = tokenRe.exec(text);
    }
    if (lastIndex < text.length) {
      parent.appendChild(document.createTextNode(text.slice(lastIndex)));
    }
  }

  function parseTableRow(line) {
    return line.replace(/^\|/, "").replace(/\|$/, "").split("|").map(function (c) { return c.trim(); });
  }

  function isTableDivider(line) {
    return /^\|?(?:\s*:?-+:?\s*\|)+\s*:?-+:?\s*\|?$/.test(line.trim());
  }

  function countLeadingSpaces(line) {
    let idx = 0;
    let spaces = 0;
    while (idx < line.length) {
      const ch = line.charAt(idx);
      if (ch === " ") {
        spaces += 1;
      } else if (ch === "\t") {
        spaces += 2;
      } else {
        break;
      }
      idx += 1;
    }
    return spaces;
  }

  function stripIndent(line, indent) {
    if (indent <= 0) {
      return line;
    }
    let idx = 0;
    let removed = 0;
    while (idx < line.length && removed < indent) {
      if (line.charAt(idx) === " ") {
        removed += 1;
        idx += 1;
      } else if (line.charAt(idx) === "\t") {
        removed += 2;
        idx += 1;
      } else {
        break;
      }
    }
    return line.slice(idx);
  }

  function renderMarkdownSafe(container, markdownText, currentDocPath, isNested) {
    clearChildren(container);
    const lines = String(markdownText || "").split("\n");
    let inFence = false;
    let fenceIndent = 0;
    let fenceTarget = container;
    let fenceLines = [];
    let listStack = [];
    let tableRows = [];
    let bqLines = [];
    let skippedTopH1 = Boolean(isNested);

    function flushBlockquote() {
      if (bqLines.length === 0) {
        return;
      }
      const bqNode = document.createElement("blockquote");
      renderMarkdownSafe(bqNode, bqLines.join("\n"), currentDocPath, true);
      if (bqNode.childNodes.length > 0) {
        container.appendChild(bqNode);
      }
      bqLines = [];
    }

    function flushLists() {
      listStack = [];
    }

    function flushTable() {
      if (tableRows.length === 0) {
        return;
      }
      const wrap = el("div", "doc-reader-table-wrap");
      const table = el("table", "doc-reader-table");
      const thead = document.createElement("thead");
      const tbody = document.createElement("tbody");
      tableRows.forEach(function (cells, rowIdx) {
        const tr = document.createElement("tr");
        const cellTag = rowIdx === 0 ? "th" : "td";
        cells.forEach(function (cellText) {
          const cell = document.createElement(cellTag);
          appendInlineMarkdown(cell, cellText, currentDocPath);
          tr.appendChild(cell);
        });
        if (rowIdx === 0) {
          thead.appendChild(tr);
        } else {
          tbody.appendChild(tr);
        }
      });
      table.appendChild(thead);
      table.appendChild(tbody);
      wrap.appendChild(table);
      container.appendChild(wrap);
      tableRows = [];
    }

    function appendListItem(tagName, indent, contentText) {
      while (listStack.length > 0 && indent < listStack[listStack.length - 1].indent) {
        listStack.pop();
      }
      let top = listStack.length > 0 ? listStack[listStack.length - 1] : null;
      if (top && indent === top.indent && top.tag !== tagName) {
        listStack.pop();
        top = listStack.length > 0 ? listStack[listStack.length - 1] : null;
      }
      if (!top || indent > top.indent) {
        const newList = document.createElement(tagName);
        if (top && top.lastLi) {
          top.lastLi.appendChild(newList);
        } else {
          container.appendChild(newList);
        }
        top = { tag: tagName, indent: indent, node: newList, lastLi: null };
        listStack.push(top);
      }
      const li = document.createElement("li");
      appendInlineMarkdown(li, contentText, currentDocPath);
      top.node.appendChild(li);
      top.lastLi = li;
    }

    lines.forEach(function (rawLine) {
      const trimmed = rawLine.trim();
      const indent = countLeadingSpaces(rawLine);

      if (trimmed.indexOf("```") === 0) {
        flushBlockquote();
        flushTable();
        if (!inFence) {
          inFence = true;
          fenceIndent = indent;
          fenceLines = [];
          const topList = listStack.length > 0 ? listStack[listStack.length - 1] : null;
          if (indent >= 2 && topList && topList.lastLi) {
            fenceTarget = topList.lastLi;
          } else {
            flushLists();
            fenceTarget = container;
          }
        } else {
          const pre = document.createElement("pre");
          pre.appendChild(el("code", "", fenceLines.join("\n")));
          fenceTarget.appendChild(pre);
          inFence = false;
          fenceIndent = 0;
          fenceTarget = container;
          fenceLines = [];
        }
        return;
      }

      if (inFence) {
        fenceLines.push(stripIndent(rawLine, fenceIndent));
        return;
      }

      if (!trimmed) {
        flushBlockquote();
        flushTable();
        flushLists();
        return;
      }

      if (trimmed === "---") {
        flushBlockquote();
        flushTable();
        flushLists();
        container.appendChild(document.createElement("hr"));
        return;
      }

      if (trimmed === ">" || trimmed.indexOf("> ") === 0) {
        flushTable();
        flushLists();
        bqLines.push(trimmed === ">" ? "" : trimmed.slice(2));
        return;
      }

      flushBlockquote();

      if (trimmed.charAt(0) === "|" && trimmed.charAt(trimmed.length - 1) === "|") {
        flushLists();
        if (!isTableDivider(trimmed)) {
          tableRows.push(parseTableRow(trimmed));
        }
        return;
      }
      flushTable();

      if (trimmed.indexOf("#### ") === 0) {
        flushLists();
        const h5 = document.createElement("h5");
        appendInlineMarkdown(h5, trimmed.slice(5), currentDocPath);
        container.appendChild(h5);
      } else if (trimmed.indexOf("### ") === 0) {
        flushLists();
        const h4 = document.createElement("h4");
        appendInlineMarkdown(h4, trimmed.slice(4), currentDocPath);
        container.appendChild(h4);
      } else if (trimmed.indexOf("## ") === 0) {
        flushLists();
        const h3 = document.createElement("h3");
        appendInlineMarkdown(h3, trimmed.slice(3), currentDocPath);
        container.appendChild(h3);
      } else if (trimmed.indexOf("# ") === 0) {
        flushLists();
        if (!skippedTopH1) {
          skippedTopH1 = true;
          return;
        }
        const h3Alt = document.createElement("h3");
        appendInlineMarkdown(h3Alt, trimmed.slice(2), currentDocPath);
        container.appendChild(h3Alt);
      } else if (trimmed.indexOf("- ") === 0 || trimmed.indexOf("* ") === 0) {
        appendListItem("ul", indent, trimmed.slice(2));
      } else if (/^\d+\.\s+/.test(trimmed)) {
        appendListItem("ol", indent, trimmed.replace(/^\d+\.\s+/, ""));
      } else {
        flushLists();
        const p = document.createElement("p");
        appendInlineMarkdown(p, trimmed, currentDocPath);
        container.appendChild(p);
      }
    });

    flushBlockquote();
    flushLists();
    flushTable();
    if (inFence && fenceLines.length > 0) {
      const pre = document.createElement("pre");
      pre.appendChild(el("code", "", fenceLines.join("\n")));
      fenceTarget.appendChild(pre);
    }
  }

  function openDocReader(chapter) {
    const dialog = document.getElementById("doc-reader-dialog");
    const titleNode = document.getElementById("doc-reader-title");
    const bodyNode = document.getElementById("doc-reader-body");
    const ghLink = document.getElementById("doc-reader-github");
    if (!dialog || !titleNode || !bodyNode || !ghLink) {
      return;
    }
    titleNode.textContent = chapter.title;
    ghLink.href = isSafeRepoUrl(chapter.github_url) ? chapter.github_url : DEFAULT_DOC_GITHUB_URL;
    renderMarkdownSafe(bodyNode, chapter.markdown, chapter.path || "docs/learning/01.md");
    if (typeof dialog.showModal === "function" && !dialog.open) {
      dialog.showModal();
    }
    dialog.scrollTop = 0;
    bodyNode.scrollTop = 0;
  }

  function renderHeroAndMeta(data) {
    const counts = data.counts || {};
    const metrics = data.metrics || {};
    const version = data.tool_version || "2.0.4";
    setText("hero-version", version);
    setText("learning-version", version);
    setText("pillars-version", version);
    setText("limits-version", version);

    const footerReleaseLink = document.getElementById("footer-release-link");
    if (footerReleaseLink) {
      const tagHref = SAFE_GITHUB_URL_PREFIX + "releases/tag/v" + version;
      if (isSafeRepoUrl(tagHref)) {
        footerReleaseLink.href = tagHref;
      }
      footerReleaseLink.textContent = "Release v" + version;
    }

    const scenariosCount = counts.scenarios != null ? counts.scenarios : 0;
    const chaptersCount = counts.learning_chapters != null ? counts.learning_chapters : 0;
    const bpfProgs = counts.bpf_programs != null ? counts.bpf_programs : 0;
    const bpfMods = counts.bpf_modules != null ? counts.bpf_modules : 0;
    const bpfMaps = counts.bpf_maps != null ? counts.bpf_maps : 0;
    const coreProtos = counts.core_protocols != null ? counts.core_protocols : 22;
    const catProtos = counts.catalog_protocols != null ? counts.catalog_protocols : 30;
    const labsPassed = counts.labs_passed != null ? counts.labs_passed : 0;
    const labsTotal = counts.labs_total != null ? counts.labs_total : 100;
    const refSources = counts.ref_sources != null ? counts.ref_sources : 116;

    setText("nav-scenarios", scenariosCount);
    setText("heading-scenarios", scenariosCount);
    setText("nav-learning", chaptersCount);
    setText("heading-learning", chaptersCount);

    setText("kpi-bpf-progs", String(bpfProgs) + "개");
    setText("kpi-bpf-mods", bpfMods);
    setText("kpi-bpf-maps", bpfMaps);
    setText("kpi-suppression", String(metrics.always_on_suppression_pct != null ? metrics.always_on_suppression_pct : 95.49) + "%");
    setText("kpi-bpf-cpu", String(metrics.bpf_cpu_1000rps_pct != null ? metrics.bpf_cpu_1000rps_pct : 2.485) + "%");
    setText("kpi-memlock-maps", metrics.memlock_baseline_maps != null ? metrics.memlock_baseline_maps : 25);
    setText("kpi-memlock", String(metrics.memlock_mib != null ? metrics.memlock_mib : 23.08) + " MiB");
    setText("kpi-protos", String(coreProtos) + " / " + String(catProtos));
    setText("kpi-labs", String(labsPassed) + " / " + String(labsTotal));
    setText("kpi-refs", refSources);

    setText("proto-core-count", coreProtos);
    setText("proto-total-count", catProtos);
    setText("labs-total-count", labsTotal);
    setText("proto-pill-all", catProtos);
    setText("proto-pill-core", coreProtos);
    setText("proto-pill-ext", Math.max(0, catProtos - coreProtos));

    const scenarios = Array.isArray(data.scenarios) ? data.scenarios : [];
    setText("sc-count-all", scenarios.length);
    setText("sc-count-kernel", scenarios.filter(function (s) { return s.category === "kernel-live"; }).length);
    setText("sc-count-diag", scenarios.filter(function (s) { return s.category === "ai-diagnosis"; }).length);
    setText("sc-count-verify", scenarios.filter(function (s) { return s.category === "verify-100"; }).length);
    setText("sc-count-preflight", scenarios.filter(function (s) { return s.category === "preflight"; }).length);
    setText("sc-count-proto", scenarios.filter(function (s) { return s.category === "proto-cli"; }).length);

    setText(
      "footer-meta",
      "v" + version + " · BPF " + bpfProgs + " progs / " +
      bpfMaps + " maps · E2E " + (metrics.non_mock_e2e_gates || "6/6 PASS") +
      " · 100-Lab " + labsPassed + "/" + labsTotal + " · M:N 보류"
    );
  }

  function renderScenarios(scenarios) {
    const grid = document.getElementById("scenario-grid");
    const statusNode = document.getElementById("scenario-match-status");
    if (!grid) {
      return;
    }
    const filtered = (scenarios || []).filter(function (sc) {
      return state.activeScenarioCat === "all" || sc.category === state.activeScenarioCat;
    });
    if (statusNode) {
      statusNode.textContent = "표시 중: " + filtered.length + " / 전체 " + (scenarios || []).length + "종";
    }
    clearChildren(grid);
    filtered.forEach(function (sc) {
      const card = el("article", "scenario-card");
      const top = el("div", "scenario-top");
      const meta = el("div", "scenario-meta");
      const orderStr = String(sc.order).padStart(2, "0");
      meta.appendChild(el("span", "scenario-badge", "SCENARIO " + orderStr));

      const chips = el("div", "chip-row");
      chips.appendChild(el("span", "chip chip-pass", sc.category_label || sc.category));
      (sc.tools || []).forEach(function (toolName) {
        chips.appendChild(el("span", "chip", toolName));
      });
      meta.appendChild(chips);
      top.appendChild(meta);
      top.appendChild(el("h3", "scenario-title", sc.title));
      top.appendChild(el("p", "scenario-desc", sc.summary));
      card.appendChild(top);

      const gifBtn = el("button", "gif-frame");
      gifBtn.type = "button";
      gifBtn.setAttribute("aria-label", sc.title + " 실행 화면 크게 보기");
      const img = document.createElement("img");
      if (isSafeGifPath(sc.gif_path)) {
        img.src = sc.gif_path;
      }
      img.alt = sc.title + " 터미널 실행 GIF";
      img.loading = "lazy";
      gifBtn.appendChild(img);
      gifBtn.addEventListener("click", function () {
        openLightbox(sc.title, sc.gif_path);
      });
      card.appendChild(gifBtn);

      const body = el("div", "scenario-body");
      if (sc.setup_command) {
        appendCommandBar(body, sc.setup_command, "1. 사전 실제 서버 기동 (비모의 워크로드)");
      }
      appendCommandBar(body, sc.command, sc.setup_command ? "2. 실커널 추적 실행 명령" : "대표 실행 명령");
      if (sc.followup_command && sc.followup_command !== sc.command) {
        appendCommandBar(body, sc.followup_command, sc.setup_command ? "3. 결과 확인 및 원격 서버 정리" : "연계 · 기계 판독 명령");
      }

      const details = el("details", "sample-details");
      details.appendChild(el("summary", "", "실측 표준 출력 및 녹화 스크립트 보기"));
      details.appendChild(el("pre", "", sc.sample_output || "(실측 출력 대기 중)"));
      const note = el("p", "table-footnote", "선언형 녹화 스크립트: ");
      note.appendChild(createSafeExternalLink(sc.tape_url, sc.tape_path));
      details.appendChild(note);
      body.appendChild(details);

      card.appendChild(body);
      grid.appendChild(card);
    });
  }

  function renderKernelLayers(layers) {
    const grid = document.getElementById("layer-grid");
    if (!grid) {
      return;
    }
    clearChildren(grid);
    (layers || []).forEach(function (item) {
      const card = el("article", "layer-card");
      const meta = el("div", "layer-meta");
      meta.appendChild(el("span", "scenario-badge", item.layer));
      if (item.program_count > 0) {
        meta.appendChild(el("span", "chip chip-pass", String(item.program_count) + " BPF progs"));
      } else {
        meta.appendChild(el("span", "chip chip-pass", String((item.maps || []).length) + " kernel maps"));
      }
      card.appendChild(meta);
      card.appendChild(el("h3", "", item.name));
      card.appendChild(el("p", "layer-detail", "측정 지표: " + item.metrics));

      const hookChips = el("div", "chip-row");
      (item.hooks || []).forEach(function (hookName) {
        hookChips.appendChild(el("span", "chip", hookName));
      });
      card.appendChild(hookChips);

      const mapChips = el("div", "chip-row");
      (item.maps || []).forEach(function (mapName) {
        mapChips.appendChild(el("span", "chip chip-pass", mapName));
      });
      card.appendChild(mapChips);

      appendCommandBar(card, item.isolate_cmd, "계층 단독 격리 명령");
      card.appendChild(el("p", "layer-limit", "적용 경계: " + item.limit));

      const srcLine = el("p", "table-footnote", "소스 모듈: ");
      srcLine.appendChild(createSafeExternalLink(item.github_url, item.source_path));
      card.appendChild(srcLine);

      grid.appendChild(card);
    });
  }

  function buildLearningCard(ch) {
    const card = el("article", "learning-card");
    const meta = el("div", "learning-meta");
    meta.appendChild(el("span", "scenario-badge", "CHAPTER " + String(ch.order).padStart(2, "0")));
    const chipCls = ch.part === "build" ? "chip chip-warn" : (ch.part === "use" ? "chip" : "chip chip-pass");
    meta.appendChild(el("span", chipCls, ch.part_label || "v2.0.4 코드 동기화"));
    card.appendChild(meta);
    card.appendChild(el("h4", "", ch.title));
    card.appendChild(el("p", "learning-summary", ch.summary));

    if (Array.isArray(ch.headings) && ch.headings.length > 0) {
      const ul = el("ul", "learning-headings");
      ch.headings.slice(0, 4).forEach(function (heading) {
        ul.appendChild(el("li", "", heading));
      });
      card.appendChild(ul);
    }

    const actions = el("div", "learning-actions");
    const readBtn = el("button", "btn-primary-link", "웹에서 바로 읽기");
    readBtn.type = "button";
    readBtn.addEventListener("click", function () {
      openDocReader(ch);
    });
    actions.appendChild(readBtn);
    actions.appendChild(createSafeExternalLink(ch.github_url, "GitHub Markdown 원문", "btn-ghost"));
    card.appendChild(actions);
    return card;
  }

  function renderLearningDocs(chapters, pillars) {
    const theoryGrid = document.getElementById("learning-theory-grid");
    const useGrid = document.getElementById("learning-use-grid");
    const buildGrid = document.getElementById("learning-build-grid");
    if (theoryGrid) {
      clearChildren(theoryGrid);
      (chapters || []).filter(function (ch) { return ch.part === "theory"; }).forEach(function (ch) {
        theoryGrid.appendChild(buildLearningCard(ch));
      });
    }
    if (useGrid) {
      clearChildren(useGrid);
      (chapters || []).filter(function (ch) { return ch.part === "use"; }).forEach(function (ch) {
        useGrid.appendChild(buildLearningCard(ch));
      });
    }
    if (buildGrid) {
      clearChildren(buildGrid);
      (chapters || []).filter(function (ch) { return ch.part === "build"; }).forEach(function (ch) {
        buildGrid.appendChild(buildLearningCard(ch));
      });
    }

    const pGrid = document.getElementById("pillars-grid");
    if (pGrid) {
      clearChildren(pGrid);
      (pillars || []).forEach(function (pillar) {
        const card = el("article", "learning-card");
        const meta = el("div", "learning-meta");
        meta.appendChild(el("span", "scenario-badge", pillar.badge));
        card.appendChild(meta);
        card.appendChild(el("h4", "", pillar.title));
        card.appendChild(el("p", "learning-summary", pillar.summary));
        const actions = el("div", "learning-actions");
        if (pillar.markdown) {
          const readPillarBtn = el("button", "btn-primary-link", "웹에서 바로 읽기");
          readPillarBtn.type = "button";
          readPillarBtn.addEventListener("click", function () {
            openDocReader(pillar);
          });
          actions.appendChild(readPillarBtn);
        }
        actions.appendChild(createSafeExternalLink(pillar.github_url, pillar.path + " 열기", "btn-ghost"));
        card.appendChild(actions);
        pGrid.appendChild(card);
      });
    }
  }

  function renderProtocolsTable() {
    const tbody = document.getElementById("proto-tbody");
    const status = document.getElementById("proto-status");
    if (!tbody || !status || !state.dataset) {
      return;
    }
    const needle = state.protoQuery.trim().toLowerCase();
    const allProtos = Array.isArray(state.dataset.protocols) ? state.dataset.protocols : [];
    const filtered = allProtos.filter(function (item) {
      if (state.activeProtoTier !== "all" && item.tier !== state.activeProtoTier) {
        return false;
      }
      if (!needle) {
        return true;
      }
      const blob = [item.id, item.name, item.osi, (item.ports || []).join(" "), item.transport, item.summary].join(" ").toLowerCase();
      return blob.indexOf(needle) !== -1;
    });
    clearChildren(tbody);
    filtered.forEach(function (item) {
      const tr = document.createElement("tr");
      tr.appendChild(el("td", "cmd-name", item.id));
      tr.appendChild(el("td", "", item.name));
      const tierCell = document.createElement("td");
      tierCell.appendChild(el("span", item.tier === "core" ? "chip chip-pass" : "chip", item.tier === "core" ? "핵심" : "확장"));
      tr.appendChild(tierCell);
      tr.appendChild(el("td", "", item.osi));
      tr.appendChild(el("td", "", (item.ports && item.ports.length) ? item.ports.join(", ") : "-"));
      const cmdCell = document.createElement("td");
      cmdCell.appendChild(el("code", "", item.inspect_cmd));
      tr.appendChild(cmdCell);
      tr.appendChild(el("td", "", item.summary));
      tbody.appendChild(tr);
    });
    status.textContent = "표시 중: " + filtered.length + " / 전체 " + allProtos.length + "종 프로토콜";
  }

  function renderVerify100Banner(summary) {
    const banner = document.getElementById("verify-100-banner");
    if (!banner || !summary) {
      return;
    }
    clearChildren(banner);
    const passed = summary.passed != null ? summary.passed : 0;
    const total = summary.total != null ? summary.total : 100;
    const osLabel = summary.os ? " · " + summary.os : "";
    const title = el(
      "strong",
      "",
      "100개 시나리오 실행 결과(모의 서버 59 · 오프라인 프로토콜 23 · 셀프테스트 7 · 호스트 6 · 에이전트 5): " +
      String(passed) + " / " + String(total) +
      " PASS (" + (summary.host || "ebpf-wire-to-code-tracer") + osLabel + " · " + (summary.kernel || "") + ")"
    );
    banner.appendChild(title);
    const bd = summary.breakdown || {};
    const chips = el("div", "verify-proof-chips");
    chips.appendChild(el("span", "chip chip-pass", "실커널 eBPF 추적 (mock_server): " + String(bd.live_ebpf_trace != null ? bd.live_ebpf_trace : 0)));
    chips.appendChild(el("span", "chip chip-pass", "BPF 셀프테스트: " + String(bd.live_bpf_selftest != null ? bd.live_bpf_selftest : 0)));
    chips.appendChild(el("span", "chip chip-pass", "Agent 라이브: " + String(bd.live_agent != null ? bd.live_agent : 0)));
    chips.appendChild(el("span", "chip", "호스트·실증 점검: " + String(bd.live_host_checks != null ? bd.live_host_checks : 0)));
    chips.appendChild(el("span", "chip", "오프라인 프로토콜: " + String(bd.offline_proto != null ? bd.offline_proto : 0)));
    banner.appendChild(chips);
  }

  function renderLabsTable() {
    const tbody = document.getElementById("lab-tbody");
    const status = document.getElementById("lab-status");
    const indicator = document.getElementById("lab-page-indicator");
    const prevBtn = document.getElementById("lab-prev-page");
    const nextBtn = document.getElementById("lab-next-page");
    if (!tbody || !status || !state.dataset) {
      return;
    }
    const needle = state.labQuery.trim().toLowerCase();
    const allLabs = Array.isArray(state.dataset.labs) ? state.dataset.labs : [];
    state.filteredLabs = allLabs.filter(function (lab) {
      if (!needle) {
        return true;
      }
      const blob = [lab.id, lab.layer, lab.domain, lab.tier_label, lab.live_status, lab.live_evidence, lab.title, lab.symptom, lab.command, lab.live_command].join(" ").toLowerCase();
      return blob.indexOf(needle) !== -1;
    });
    const totalPages = Math.max(1, Math.ceil(state.filteredLabs.length / LAB_PAGE_SIZE));
    if (state.labPage >= totalPages) {
      state.labPage = totalPages - 1;
    }
    const start = state.labPage * LAB_PAGE_SIZE;
    const pageItems = state.filteredLabs.slice(start, start + LAB_PAGE_SIZE);

    clearChildren(tbody);
    pageItems.forEach(function (lab) {
      const tr = document.createElement("tr");
      tr.appendChild(el("td", "cmd-name", "#" + String(lab.id).padStart(3, "0")));
      const layerTd = document.createElement("td");
      layerTd.appendChild(el("span", "chip chip-pass", lab.layer));
      tr.appendChild(layerTd);
      const tierTd = document.createElement("td");
      tierTd.appendChild(el("span", lab.live_status === "PASS" ? "chip chip-pass" : "chip chip-warn", lab.live_status || "PENDING"));
      tierTd.appendChild(el("div", "table-footnote", lab.tier_label || lab.domain));
      if (lab.live_evidence) {
        tierTd.appendChild(el("code", "", lab.live_evidence));
      }
      tr.appendChild(tierTd);
      const descTd = document.createElement("td");
      descTd.appendChild(el("strong", "", lab.title));
      descTd.appendChild(el("div", "table-footnote", lab.symptom));
      tr.appendChild(descTd);
      const cmdTd = document.createElement("td");
      cmdTd.appendChild(el("code", "", lab.live_command || lab.command));
      tr.appendChild(cmdTd);
      tbody.appendChild(tr);
    });

    if (indicator) {
      indicator.textContent = "페이지 " + (state.labPage + 1) + " / " + totalPages;
    }
    if (prevBtn) {
      prevBtn.disabled = state.labPage <= 0;
    }
    if (nextBtn) {
      nextBtn.disabled = state.labPage >= totalPages - 1;
    }
    status.textContent = "일치 랩: " + state.filteredLabs.length + " / 전체 " + allLabs.length + "대 랩";
  }

  function bindDialogBackdropClose(dialog) {
    if (!dialog) {
      return;
    }
    dialog.addEventListener("click", function (ev) {
      if (ev.target !== dialog || (ev.clientX === 0 && ev.clientY === 0)) {
        return;
      }
      const rect = dialog.getBoundingClientRect();
      const outside =
        ev.clientX < rect.left ||
        ev.clientX > rect.right ||
        ev.clientY < rect.top ||
        ev.clientY > rect.bottom;
      if (outside) {
        dialog.close();
      }
    });
  }

  function setupInteractions() {
    const themeToggle = document.getElementById("theme-toggle");
    if (themeToggle) {
      themeToggle.addEventListener("click", function () {
        const html = document.documentElement;
        const isDark = html.getAttribute("data-theme") !== "light";
        html.setAttribute("data-theme", isDark ? "light" : "dark");
        themeToggle.textContent = isDark ? "다크 모드" : "라이트 모드";
      });
    }

    document.querySelectorAll("#scenario-filter-pills .pill").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.activeScenarioCat = btn.getAttribute("data-scenario-cat") || "all";
        document.querySelectorAll("#scenario-filter-pills .pill").forEach(function (other) {
          const active = other === btn;
          other.classList.toggle("active", active);
          other.setAttribute("aria-pressed", active ? "true" : "false");
        });
        renderScenarios(state.dataset ? state.dataset.scenarios : []);
      });
    });

    document.querySelectorAll("#proto-tier-pills .pill").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.activeProtoTier = btn.getAttribute("data-proto-tier") || "all";
        document.querySelectorAll("#proto-tier-pills .pill").forEach(function (other) {
          const active = other === btn;
          other.classList.toggle("active", active);
          other.setAttribute("aria-pressed", active ? "true" : "false");
        });
        renderProtocolsTable();
      });
    });

    const protoSearch = document.getElementById("proto-search");
    if (protoSearch) {
      protoSearch.addEventListener("input", function (ev) {
        state.protoQuery = ev.target.value || "";
        renderProtocolsTable();
      });
    }

    const labSearch = document.getElementById("lab-search");
    if (labSearch) {
      labSearch.addEventListener("input", function (ev) {
        state.labQuery = ev.target.value || "";
        state.labPage = 0;
        renderLabsTable();
      });
    }

    const prevBtn = document.getElementById("lab-prev-page");
    if (prevBtn) {
      prevBtn.addEventListener("click", function () {
        if (state.labPage > 0) {
          state.labPage -= 1;
          renderLabsTable();
        }
      });
    }

    const nextBtn = document.getElementById("lab-next-page");
    if (nextBtn) {
      nextBtn.addEventListener("click", function () {
        state.labPage += 1;
        renderLabsTable();
      });
    }

    const lbClose = document.getElementById("lightbox-close");
    const lbDialog = document.getElementById("gif-lightbox");
    if (lbClose && lbDialog) {
      lbClose.addEventListener("click", function () { lbDialog.close(); });
    }
    bindDialogBackdropClose(lbDialog);

    const openBlueprintBtn = document.getElementById("open-blueprint-reader-btn");
    if (openBlueprintBtn) {
      openBlueprintBtn.addEventListener("click", function () {
        const doc = findLearningChapterByPath("references/05_full_follow_along_blueprint.md");
        if (doc) { openDocReader(doc); }
      });
    }

    const openAuditBtn = document.getElementById("open-audit-reader-btn");
    if (openAuditBtn) {
      openAuditBtn.addEventListener("click", function () {
        const doc = findLearningChapterByPath("references/01_claim_and_metric_audit.md");
        if (doc) { openDocReader(doc); }
      });
    }

    const docClose = document.getElementById("doc-reader-close");
    const docDialog = document.getElementById("doc-reader-dialog");
    if (docClose && docDialog) {
      docClose.addEventListener("click", function () { docDialog.close(); });
    }
    bindDialogBackdropClose(docDialog);
  }

  function renderAll(data) {
    state.dataset = data;
    renderHeroAndMeta(data);
    renderScenarios(data.scenarios || []);
    renderKernelLayers(data.kernel_layers || []);
    renderLearningDocs(data.learning_docs || [], data.reference_pillars || []);
    renderProtocolsTable();
    renderVerify100Banner(data.verify_100_summary || {});
    renderLabsTable();
  }

  function boot() {
    setupInteractions();
    if (window.KRAY_SHOWCASE_DATA) {
      renderAll(window.KRAY_SHOWCASE_DATA);
      return;
    }
    fetch("./data.json")
      .then(function (resp) { return resp.json(); })
      .then(renderAll)
      .catch(function () {
        setText("footer-meta", "데이터 로드 실패: data.js 또는 data.json을 확인하세요.");
      });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
