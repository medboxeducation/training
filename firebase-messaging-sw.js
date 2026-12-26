/* MedBox.Edu — Service Worker لإشعارات الموبايل (Android Chrome + iOS Safari PWA + Desktop)
 * ضع هذا الملف في نفس المجلد الرئيسي بجانب index.html بالاسم: firebase-messaging-sw.js
 * يعالج حدث push مباشرةً بدون انتظار Firebase SDK حتى يعمل 100% بعد إغلاق المتصفح.
 */

self.addEventListener('install', () => {
    self.skipWaiting();
});

self.addEventListener('activate', (event) => {
    event.waitUntil(self.clients.claim());
});

// معالجة فورية ومضمونة لكل إشعار وارد (متوافقة تماماً مع Android و iOS Safari PWA و Desktop)
self.addEventListener('push', (event) => {
    let payload = {};
    try {
        if (event.data) payload = event.data.json();
    } catch (_) {
        try {
            payload = { notification: { title: 'إشعار جديد — MedBox.Edu', body: event.data.text() } };
        } catch (__) {}
    }

    const notifData = payload.notification || {};
    const customData = payload.data || {};
    const type  = customData.type || '';
    const isCall = type === 'call';
    const title = notifData.title || customData.title || (isCall ? '📞 مكالمة واردة — MedBox.Edu' : 'إشعار جديد — MedBox.Edu');
    const body  = notifData.body  || customData.body  || '';
    const convId = customData.convId || '';
    const tag   = isCall ? ('medbox_call_' + (convId || Date.now())) : (customData.tag || ('medbox_' + Date.now()));
    const url   = customData.url || './';

    // تجنّب الخيارات غير المدعومة على iOS (مثل data:image/svg+xml) لضمان عدم إسقاط الإشعار
    const options = {
        body,
        tag,
        renotify: true,
        dir: 'rtl',
        lang: 'ar',
        vibrate: isCall ? [500, 200, 500, 200, 500, 200, 500] : [200, 100, 200],
        data: {
            url,
            convId,
            type
        }
    };

    // تحسين تجربة المكالمات الواردة على Android و Desktop (يتجاهلها iOS بأمان)
    if (isCall) {
        options.requireInteraction = true;
        options.actions = [
            { action: 'answer', title: 'رد' },
            { action: 'reject', title: 'رفض' }
        ];
    }

    event.waitUntil(self.registration.showNotification(title, options));
});

// فتح أو تركيز التطبيق عند النقر على الإشعار أو أزرار الرد/الرفض
self.addEventListener('notificationclick', (event) => {
    event.notification.close();
    const data = event.notification?.data || {};
    const action = event.action || '';
    const convId = data.convId || '';
    let targetUrl = data.url || './';

    if (data.type === 'call' && action) {
        const sep = targetUrl.includes('?') ? '&' : '?';
        targetUrl = `${targetUrl}${sep}callAction=${encodeURIComponent(action)}&convId=${encodeURIComponent(convId)}`;
    }

    event.waitUntil(
        self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((windowClients) => {
            for (const client of windowClients) {
                if ('focus' in client) {
                    if (data.type === 'call' && action && client.postMessage) {
                        client.postMessage({ type: 'MEDBOX_CALL_ACTION', action, convId });
                    } else if (client.postMessage) {
                        client.postMessage({ type: 'MEDBOX_NOTIF_CLICK', data });
                    }
                    return client.focus();
                }
            }
            if (self.clients.openWindow) return self.clients.openWindow(targetUrl);
        })
    );
});