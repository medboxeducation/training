/* MedBox.Edu — Firebase Cloud Messaging Service Worker
 * ضع هذا الملف في نفس المجلد الرئيسي بجانب index.html
 * يتيح وصول إشعارات نظام الموبايل حتى عند إغلاق المتصفح بالكامل.
 */
importScripts('https://www.gstatic.com/firebasejs/10.12.2/firebase-app-compat.js');
importScripts('https://www.gstatic.com/firebasejs/10.12.2/firebase-messaging-compat.js');

let _swMessagingReady = false;

function _initSwFirebase(config) {
    if (_swMessagingReady || !config || !config.apiKey) return;
    try {
        if (!firebase.apps.length) {
            firebase.initializeApp(config);
        }
        const messaging = firebase.messaging();
        messaging.onBackgroundMessage((payload) => {
            const title = payload?.notification?.title || payload?.data?.title || 'إشعار جديد — MedBox.Edu';
            const body  = payload?.notification?.body  || payload?.data?.body  || '';
            const tag   = payload?.data?.tag || ('medbox_bg_' + Date.now());
            const url   = payload?.data?.url || './';

            self.registration.showNotification(title, {
                body,
                tag,
                dir: 'rtl',
                lang: 'ar',
                vibrate: [200, 100, 200],
                requireInteraction: true,
                data: { url }
            });
        });
        _swMessagingReady = true;
    } catch (e) {
        console.warn('[SW] Firebase init error:', e);
    }
}

self.addEventListener('message', (event) => {
    if (event.data && event.data.type === 'INIT_FIREBASE' && event.data.config) {
        _initSwFirebase(event.data.config);
    }
});

self.addEventListener('push', (event) => {
    if (_swMessagingReady || !event.data) return;
    try {
        const payload = event.data.json();
        const title = payload?.notification?.title || payload?.data?.title || 'إشعار جديد — MedBox.Edu';
        const body  = payload?.notification?.body  || payload?.data?.body  || '';
        const url   = payload?.data?.url || './';
        event.waitUntil(
            self.registration.showNotification(title, {
                body,
                dir: 'rtl',
                lang: 'ar',
                vibrate: [200, 100, 200],
                data: { url }
            })
        );
    } catch (_) {}
});

self.addEventListener('notificationclick', (event) => {
    event.notification.close();
    const targetUrl = event.notification?.data?.url || './';
    event.waitUntil(
        clients.matchAll({ type: 'window', includeUncontrolled: true }).then((windowClients) => {
            for (const client of windowClients) {
                if ('focus' in client) return client.focus();
            }
            if (clients.openWindow) return clients.openWindow(targetUrl);
        })
    );
});