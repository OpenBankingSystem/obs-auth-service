# Активація клієнтського облікового запису

Trusted onboarding спочатку створює identity через ProvisionCustomerIdentity, отримує userId і готує персональний профіль та корпоративне членство. Identity залишається PENDING_ACTIVATION до підтвердження одноразового запрошення.

## Видати запрошення

Внутрішній mTLS RPC CustomerIdentityService.IssueActivationGrant потребує точного SPIFFE caller у AUTH_ACTIVATION_CALLERS. AUTH_PROVISIONING_CALLERS окремо дозволяє створення identity; доступ до одного методу не надає доступу до іншого. auth.login.enabled має бути увімкнений із JWT та reference encryption keys. Без цього issuance повертає FAILED_PRECONDITION.

```json
{
  "idempotencyKey": "activation-1",
  "userId": "<userId від Auth>",
  "loginIdentifier": "yuliia.zghoranska"
}
```

Логін нормалізується до lower case; дозволені 3–64 ASCII символи, перший — літера/цифра, далі також крапка, дефіс та underscore. Банк призначає логін; клієнт не змінює його під час активації. Резервування логіна захищає ще не активовані запрошення від конфліктів. Зміна призначеного логіна й повторне використання чужого логіна цим API не підтримуються.

Відповідь містить activationSecret та expiresAt. Секрет — випадкові 256 біт; Auth зберігає digest і зашифровану копію лише для ідемпотентної видачі. Той самий caller/key/payload повертає те саме чинне запрошення. Зміна payload — FAILED_PRECONDITION. Повтор уже використаного, відкликаного чи простроченого grant — FAILED_PRECONDITION. Новий ключ для тієї самої PENDING identity та логіна видає новий grant і відкликає попередній.

AUTH_ACTIVATION_TTL за замовчуванням PT24H, максимум 7 діб. Timestamp нормалізовано до мікросекунд PostgreSQL, тому replay не змінює expiresAt. Ідентичність зі станом ACTIVE/BLOCKED/CLOSED не може отримати первинне запрошення.

Trusted caller доставляє запрошення через погоджений захищений канал. Auth не надсилає email/SMS. Секрет не можна логувати, вкладати в query string або передавати в довільний redirect. Строк retention зашифрованих receipts має бути налаштований в оточенні.

## Встановити пароль

Клієнт отримує CSRF token через GET /api/auth/csrf і передає його в повернутому headerName:

```http
POST /api/auth/activate
Content-Type: application/json
<CSRF header>: <CSRF token>
```

```json
{"activationSecret":"<секрет запрошення>","password":"<новий пароль>"}
```

Запит потребує HTTPS. Пароль має щонайменше 12 Unicode символів та не більше 72 UTF-8 байтів; контрольні символи відхиляються. Пароль не обрізається перед BCrypt. Успіх — 204 і Cache-Control: no-store. Однією транзакцією записуються підтверджений LOGIN, hash пароля, використання grant, ACTIVE/securityVersion та аудит. Конкурентна активація має лише одного переможця.

Активація не відкриває сесію й не видає токенів. Після підтвердженого enrollment TOTP користувач проходить звичайні login, risk assessment і MFA. Невірний/прострочений/використаний grant дає загальну 401 без інформації про identity, слабкий/занадто довгий пароль — 400, відсутній CSRF — 403, перевищений ліміт спроб — 429. Rate limits зберігаються в PostgreSQL за IP та digest grant; секрети не потрапляють у rate bucket keys.

Активація й відновлення пароля є різними сценаріями. Recovery, зміна логіна, керування identity status працівником та повторне onboarding чинної identity потребують окремих контрактів.

Перевірки покривають issuance через реальний mTLS, replay/конфлікти, зайнятий логін, прострочення, заміну grant, HTTP/CSRF, точність часу, паралельне погашення та login після активації без SQL seed credentials.
