
// 仅需保留一次初始化函数
window.initZxAuthenticationPanel = () => {

    const panel = document.getElementById('zxauthenticationPanel');
    if (!panel) return;

    /* 事件委托：捕获所有带 .zxauthentication-singin-swith 的子节点 */
    panel.addEventListener('click', e => {
        if (e.target.closest('.zxauthentication-singin-swith')) {
            e.stopPropagation();
            panel.classList.toggle('zxauthentication-state-a');
        }
    });

    /* 点击面板外任意位置关闭 */
    document.addEventListener('click', e => {
        if (!panel.contains(e.target)) {
            panel.classList.remove('zxauthentication-state-a');
        }
    });
};

window.zxAuthBootstrap = async function (bootstrapUrl) {
    const res = await fetch(bootstrapUrl, {
        method: 'POST',
        credentials: 'include' // ★ 关键：携带站内 Cookie
    });
    if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error('bootstrap failed: ' + res.status + ' ' + text);
    }
    return await res.json(); // { ticket, expiresAt }
};
window.zxAuthenticationSubmitForm = function (form) {
    if (form && typeof form.submit === 'function') {
        form.submit();
    } else {
        throw new Error("form is not ready");
    }
};
