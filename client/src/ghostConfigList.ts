// The embedded Ghost binary is serving a live scan. Add its missing shortcuts
// from the same-origin host page, without replacing/restarting that process.
// Use a separate card class: old collectConfigPayload assumes every
// .config-engine has Key/Email inputs, so shortcut cards must not match it.
export function installBDZiyiConfigList(doc: Document, openConfig: () => void): () => void {
  const box = doc.getElementById('configEngines');
  if (!box) return () => {};
  const sectionId = 'assetx-bdziyi-config-list';
  const style = doc.createElement('style');
  style.textContent = `
    #${sectionId} .bdziyi-source-card {min-width:0; padding:12px; border:1px solid #2a2f3a; border-radius:6px; background:#0f1319; color:#cfd6e6;}
    #${sectionId} .bdziyi-card-name {color:#7cd1ff; font-weight:600; padding-bottom:8px; border-bottom:1px solid #202936;}
    #${sectionId} .bdziyi-card-info {margin:10px 0; color:#9aa4b2; font-size:12px; line-height:1.7;}
    body.theme-light #${sectionId} .bdziyi-source-card {background:#fff; color:#24292f; border-color:#d0d7de;}
    body.theme-light #${sectionId} .bdziyi-card-name {color:#0969da; border-color:#d8dee4;}
    body.theme-light #${sectionId} .bdziyi-card-info {color:#57606a;}
  `;
  doc.head.appendChild(style);
  function install() {
    if (box!.querySelector('.config-engine[data-engine="bdziyi"]')) {
      doc.getElementById(sectionId)?.remove();
      return;
    }
    if (doc.getElementById(sectionId)) return;
    const section = doc.createElement('section');
    section.id = sectionId;
    section.className = 'config-cat';
    const heading = doc.createElement('div');
    heading.className = 'cat-head';
    const title = doc.createElement('span');
    title.className = 'cat-title'; title.textContent = 'BDZiyi 快速配置';
    const count = doc.createElement('span');
    count.className = 'cat-count'; count.textContent = '1';
    const hint = doc.createElement('span');
    hint.className = 'cat-hint'; hint.textContent = '一个 Cookie，FOFA / ZoomEye / ICP 共用。';
    heading.append(title, count, hint);
    const cards = doc.createElement('div');
    cards.className = 'config-engines';
    {
      const card = doc.createElement('div');
      card.className = 'bdziyi-source-card'; card.dataset.source = 'bdziyi';
      const nameEl = doc.createElement('div');
      nameEl.className = 'bdziyi-card-name'; nameEl.textContent = 'bdziyi';
      const info = doc.createElement('div');
      info.className = 'bdziyi-card-info';
      info.append(doc.createTextNode('FOFA / ZoomEye / ICP · 共用登录 Cookie'), doc.createElement('br'));
      const link = doc.createElement('a');
      link.href = 'https://bdziyi.com/'; link.target = '_blank'; link.rel = 'noopener noreferrer'; link.textContent = '打开 BDZiyi';
      info.append(link);
      const button = doc.createElement('button');
      button.type = 'button'; button.textContent = '配置 Cookie';
      button.addEventListener('click', openConfig);
      card.append(nameEl, info, button); cards.append(card);
    }
    section.append(heading, cards);
    box!.prepend(section);
  }
  install();
  const observer = new MutationObserver(install);
  observer.observe(box, { childList: true });
  return () => { observer.disconnect(); doc.getElementById(sectionId)?.remove(); style.remove(); };
}
