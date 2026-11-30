/* MedBox.Edu — Service Worker لإشعارات الموبايل (Android Chrome + iOS Safari PWA)
 * ضع هذا الملف في نفس المجلد الرئيسي بجانب index.html
 * يعالج حدث push مباشرةً بدون انتظار Firebase SDK حتى يعمل 100% بعد إغلاق المتصفح.
 */

self.addEventListener('install', () => {
    self.skipWaiting();
});

self.addEventListener('activate', (event) => {
    event.waitUntil(self.clients.claim());
});

// معالجة فورية ومضمونة لكل إشعار وارد (متوافقة تماماً مع Android و iOS Safari PWA)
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
    const title = notifData.title || customData.title || 'إشعار جديد — MedBox.Edu';
    const body  = notifData.body  || customData.body  || '';
    const tag   = customData.tag  || ('medbox_' + Date.now());
    const url   = customData.url  || './';

    // تجنّب الخيارات غير المدعومة على iOS (مثل data:image/svg+xml) لضمان عدم إسقاط الإشعار
    const options = {
        body,
        tag,
        renotify: true,
        dir: 'rtl',
        lang: 'ar',
        vibrate: [200, 100, 200],
        data: {
            url,
            convId: customData.convId || '',
            type: customData.type || ''
        }
    };

    event.waitUntil(self.registration.showNotification(title, options));
});

// فتح أو تركيز التطبيق عند النقر على الإشعار في الموبايل
self.addEventListener('notificationclick', (event) => {
    event.notification.close();
    const targetUrl = event.notification?.data?.url || './';
    event.waitUntil(
        self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((windowClients) => {
            for (const client of windowClients) {
                if ('focus' in client) return client.focus();
            }
            if (self.clients.openWindow) return self.clients.openWindow(targetUrl);
        })
    );
});