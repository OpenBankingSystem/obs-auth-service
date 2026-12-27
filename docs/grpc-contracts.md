# gRPC-контракти v1

Контракти v1 мають Java code generation. Auth реалізує внутрішній сервер ідентичностей і перевірки сесій; профілі та дозволи надає окремий `obs-corporate-access-service`.

Кожен сервіс володіє protobuf-файлом свого API в `api/src/main/proto/obs/<domain>/v1` та збирає з нього окремий Java API artifact. Auth залежить від API artifacts MFA, Anti-fraud і Corporate Access, а не від їхніх реалізацій. Спільної БД, читання чужих схем і копій чужих entities немає. Package `ua.obs` — початковий namespace нового проєкту.

## API

| Власник | Service | RPC |
| --- | --- | --- |
| Auth | CustomerIdentityService | ProvisionCustomerIdentity, GetIdentityStatus, CheckSession |
| MFA | AuthenticationChallengeService | BeginAuthenticationChallenge, VerifyAuthenticationChallenge |
| Anti-fraud | AuthenticationRiskService | AssessAuthenticationRisk |
| Corporate Access | CorporateProfileAccessService | ListAccessibleProfiles, ResolveProfileAccess, CheckProfilePermission |

Auth координує password → risk → MFA → session. ALLOW антифроду не скасовує базову вимогу MFA. STEP_UP повертає ідентифікатор політики; Auth та MFA мають спільно визначений реєстр політик і правила їх поєднання до реалізації. Невідомі політики, enum UNSPECIFIED і незнайомі enum-значення не дозволяють завершити вхід.

Контракт доступу: `obs.access.v1`, Java package `ua.obs.access.api.v1`, artifact `ua.obs:obs-corporate-access-api:0.1.0-SNAPSHOT`. Попередній `obs.corporate.v1` належав skeleton; Auth більше його не викликає.

Вибір профілю викликає ResolveProfileAccess. Auth звіряє userId/profileId, отримує legalEntityId з відповіді Corporate Access і видає токен контексту. Auth перевіряє свіжість `evaluatedAt`: не старіше 30 секунд і не далі ніж 5 секунд у майбутньому; канонічний UUID v7 компанії та непорожню версію політики для дозволу. Відмова має timestamp, але не розкриває entity details.

`ListAccessibleProfiles` має default `page_size=0` → 50 та maximum 100. Auth відхиляє завелику сторінку, дублікати profile IDs, неканонічні UUID v7, назви понад 255 символів та cursor понад 2048. Результат ListAccessibleProfiles не є дозволом на майбутню операцію. CheckProfilePermission щоразу перевіряє весь контекст, активність членства та право на дію/ресурс; сама наявність JWT або FeatureCode доступ не надає.

## Обов'язкові правила реалізації

- UUID: канонічний формат, непорожнє значення. Внутрішні ID генеруються як UUID v7 у Java. API рядки не маскують їхню часову складову; непрозорі зовнішні посилання належать external API.
- Усі RPC вимагають mTLS, перевірку workload і allowlist викликів. ProvisionCustomerIdentity доступний лише provisioning workflow. Довільний сервіс не може довільно читати ідентичності чи перевіряти чужі MFA.
- Auth є початковим власником userId. Provisioning створює PENDING_ACTIVATION без пароля; активація та підтвердження login identifiers — окремий майбутній сценарій. Пара source_system/source_subject_id унікальна; повторне provisioning не змінює існуючу ідентичність.
- Idempotency key обов'язковий для provisioning, початку/перевірки challenge та risk assessment. Scope: автентифікований caller + RPC + key. Зберігаємо fingerprint запиту й результат; інший payload з тим самим ключем → FAILED_PRECONDITION. Для fingerprint MFA proof потрібен keyed digest; proof у відкритому вигляді не зберігається.
- Запис idempotency виконується атомарно зі зміною стану. Для MFA і ризику він зберігається щонайменше протягом життя спроби плюс узгоджене вікно повторів; provisioning має постійну унікальність source reference. Конкретні TTL визначаємо у політиках перед реалізацією.
- Challenge прив'язаний до userId, attemptId, мети authentication та політики. Один успішний challenge не підтверджує іншу спробу. Same-key повтор успіху після timeout повертає той самий результат; новий ключ після споживання → ALREADY_USED.
- Потрібні обмеження довжини всіх string-полів, розміру gRPC message, частоти запитів і спроб OTP. Початкові межі: UUID 36 символів, idempotency key 128, source references 255, policy/feature/action 128, resourceId 255, page token 2048, proof 1024, user-agent 1024; IP перевіряється як адреса. Непорожні обов'язкові поля перевіряються сервером: proto3 сам цього не гарантує.
- Обов'язкові timestamp перевіряються на присутність, допустимість і строк дії. Успішна MFA-відповідь без binding fields, verifiedAt, validUntil або policy відхиляється. Risk decision після validUntil переоцінюється.
- Кожен виклик має deadline з бюджету батьківського запиту. Лише читання й запити зі збереженою ідемпотентністю допускають обмежені повтори; cancellation передається вниз. UNAVAILABLE/DEADLINE_EXCEEDED не перетворюються на ALLOW або VERIFIED.
- Заборонено логувати protobuf-запити цілком: proof, login identifiers, IP і device signals потребують redaction/minimization. Передаємо trace context у metadata, не у бізнес-повідомленнях.
- Відмова доступу — нормальна відповідь allowed=false; неіснуючий і чужий профіль нерозрізнювані. CheckSession повертає active=false для чужої пари userId/sessionId. Несправність сховища повертає помилку RPC, а не результат перевірки.

## Помилки та сумісність

INVALID_ARGUMENT — некоректний запит; UNAUTHENTICATED — відсутня/недійсна workload identity; PERMISSION_DENIED — caller не має доступу до RPC; NOT_FOUND — відсутня identity для дозволеного lookup; FAILED_PRECONDITION — несумісний стан або конфлікт ідемпотентності; RESOURCE_EXHAUSTED — ліміт; UNAVAILABLE — тимчасова недоступність. Деталі передаються через google.rpc.ErrorInfo у grpc-status-details-bin з domain власника і стабільним reason; без proof або персональних даних.

Бізнес-відмови MFA передаються enum outcome. Невалідний або чужий challenge не розкривається: PERMISSION_DENIED з узагальненим reason CHALLENGE_ACCESS_DENIED. External API приховує внутрішні деталі й не розкриває існування логіна.

Номери видалених полів і enum-значень резервуються; значення не перейменовуються й не перевикористовуються. Сумісні додавання залишаються у v1; несумісні зміни створюють v2. Дескриптори слугують базою для майбутньої CI-перевірки сумісності.

## Наступна реалізація

Підключені Java/gRPC generation, Auth skeleton, міграції, mTLS authorization і handlers identity/session. API artifacts поки встановлюються локально; публікація у registry ще не налаштована. Для клієнтських JWT реалізовано [JWKS та ротацію ключів](jwks.md). Перевірки provisioning, сесій, refresh rotation та mTLS виконуються з PostgreSQL 18; перевірки небезпечних відповідей залежностей — через in-process gRPC.
