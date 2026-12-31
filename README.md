# OBS Client Auth Service

Java 25, Spring Boot 4.0.11, Spring gRPC 1.0.3, PostgreSQL 18, OpenTelemetry.

## Що реалізовано

- Окремий `api` artifact із protobuf-повідомленнями та Java/gRPC stubs.
- `app`: gRPC provisioning ідентичності, перевірка її стану та сесії.
- Власна схема `auth`, Flyway-міграція, UUID v7, транзакційний аудит.
- Ідемпотентний provisioning із захистом від конкурентних повторів.
- Одноразові запрошення, резервування логіна й HTTP активація з встановленням пароля; активація не обходить MFA.
- Внутрішня логіка створення сесії, ротації refresh-секрету та logout. Повторне використання refresh відкликає сесію; зберігаються лише SHA-256 digests випадкових 256-бітних секретів.
- gRPC-клієнти MFA, Anti-fraud і Corporate Access з deadlines та перевірками прив'язки відповідей до користувача/спроби/профілю.
- mTLS із точними allowlists URI SAN workload; default deny. JWT користувача або userId у metadata не заміняє ідентичність сервісу.
- Actuator liveness/readiness, OpenTelemetry, Dockerfile, локальний PostgreSQL Compose та Kubernetes-шаблон.

**Для запуску сценарію входу** потрібні окремі ключі JWT/reference encryption, увімкнений HTTP API та налаштовані MFA, Anti-fraud і Corporate Access. Вибір профілю викликає `CorporateProfileAccessService` із власного artifact `obs-corporate-access-api`; API реєстру компаній у Auth не підключається. SessionStore не є публічним API створення сесій.

Redis зараз не потрібен: сесії та ротація refresh зберігаються в PostgreSQL. Надалі Redis може обслуговувати rate limits і обмежені кеші; access/refresh-секрети туди не записуються. Інші сервіси перевіряють сесію через gRPC, без прямого читання Auth DB чи Redis.

## Збірка і тести

Для запуску потрібен SunJSSE з `X25519MLKEM768` (перевірено на Temurin 25.0.5.1). [Спільна політика TLS 1.3](../obs-tls/README.md) забороняє класичний обмін ключами. Перед прямим викликом Maven виконайте `mvn -f ../obs-tls/pom.xml install`.

Потрібні Java 25, Maven і запущений Docker. Репозиторії лежать поруч у каталозі `banking`.

```bash
bash scripts/verify.sh
```

Скрипт встановлює API artifacts `obs-mfa-service`, `obs-anti-fraud-service`, `obs-corporate-access-service` через `-pl api -am` у локальний Maven repository, потім виконує Auth `verify`. Інтеграційні тести запускають ізольований PostgreSQL 18 через Testcontainers, застосовують міграції та генерують тимчасовий test-only CA і сертифікати. За відсутності Docker тести завершуються помилкою, не пропускаються.

API modules не залежать від бізнес-коду іншого сервісу. У майбутньому artifacts публікуються у Maven registry й Docker build більше не потребуватиме checkout сусідніх репозиторіїв.

## Локальний запуск

```bash
docker compose up -d
java -jar app/target/obs-auth-app-0.1.0-SNAPSHOT.jar --spring.profiles.active=local
```

HTTP слухає `127.0.0.1:8080`, gRPC — `127.0.0.1:9090`; health — `/actuator/health/readiness`. Профіль local вимикає TLS лише для локального запуску, але не обходить workload authorization: захищені RPC без сертифіката відхиляються. Для роботи з RPC запускайте звичайний профіль із TLS-конфігурацією, як у integration tests. Compose не містить production-паролів; локальний пароль не використовувати поза локальним оточенням.

Звичайний профіль вимагає AUTH_DB_URL, AUTH_DB_USERNAME, AUTH_DB_PASSWORD, AUTH_TLS_CERTIFICATE, AUTH_TLS_PRIVATE_KEY і AUTH_TLS_CA. TLS-поля — шляхи до PEM-файлів. **За gateway задайте `AUTH_TRUSTED_PROXY_CIDRS`** — IP або CIDR gateway через кому. Лише від цих адрес Auth приймає адресу клієнта з `X-Forwarded-For`; запит від них без коректного заголовка отримує 400. Якщо список порожній, Auth попереджає в журналі, а всі клієнти за gateway мають одну адресу в лімітах входу, антифроді та аудиті. Сам Auth має бути недоступний іншим адресам із цих діапазонів. Ліміти рахують IPv6 за мережею `/64`.

AUTH_PROVISIONING_CALLERS, AUTH_IDENTITY_READERS, AUTH_SESSION_READERS — comma-separated точні URI SAN у форматі `spiffe://...`; порожня конфігурація забороняє всі RPC. MFA й Anti-fraud адресуються через `AUTH_MFA_ADDRESS`, `AUTH_ANTI_FRAUD_ADDRESS`. Профілі та права надає `obs-corporate-access-service` через `AUTH_ACCESS_ADDRESS` (типово `obs-corporate-access-service:9094`); `AUTH_CORPORATE_ADDRESS` залишається compatibility fallback. `obs-corporate-service` є реєстром компаній і більше не постачає Auth API доступу.

## Події для Anti-fraud

Auth повідомляє antifraud про результати другого фактора (`ReportAuthenticationOutcome`) і про зміни безпеки (`RecordSecurityEvent`):
- `CREDENTIAL_SET` — під час активації;
- `IDENTITY_BLOCKED` / `IDENTITY_UNBLOCKED` — коли банк змінює статус.

Подія записується в `auth.risk_event_outbox` у тій самій транзакції, що й зміна. Результат MFA записується одразу після відповіді MFA. Доставляє `RiskEventDispatcher`, щонайменше один раз:
- ключ ідемпотентності — UUIDv7 рядка outbox;
- `UNAVAILABLE` повторюється з експоненційною затримкою до 10 хвилин;
- `INVALID_ARGUMENT`, `NOT_FOUND`, `ALREADY_EXISTS` паркуються як failed з кодом помилки.

Збій доставки ніколи не ламає вхід. Workload Auth має бути у `FRAUD_RISK_CALLERS` і `FRAUD_EVENT_SOURCES`. `AUTH_RISK_EVENTS_DISPATCH_ENABLED` (типово `true`) і `AUTH_RISK_EVENTS_DISPATCH_INTERVAL` (типово `2s`) керують доставкою. Доставлені рядки видаляються через 7 днів.

Кілька спроб входу з правильним паролем, але невдалим другим фактором, дають автоматичне блокування в antifraud: наступний вхід отримає `DENY`, доки оператор його не зніме.

## Docker і Kubernetes

З батьківського каталогу `banking`:

```bash
docker build -f obs-auth-service/Dockerfile -t obs-auth-service:0.1.0 .
```

Dockerfile використовує окремі build/runtime stages і непривілейованого runtime-користувача. Тести запускаються перед image build, не всередині нього. Dockerfile-specific ignore включає лише потрібні вихідні файли сервісу та його залежностей, без Git, локальних secrets і target.

`deploy/kubernetes/auth.yml` — шаблон, не готове production-розгортання: перед застосуванням задайте immutable image, namespace, TLS/DB secrets та workload allowlists. Image і manifests у кластер не публікуються автоматично. Міграції зараз запускаються застосунком; у production окремий migration job із DDL-правами та runtime-role без DDL потрібно узгодити до першого розгортання. Retention аудиту/спроб/токенів, network policies та керування ключами потребують окремої конфігурації оточення.

## Документи

- [Архітектура](docs/auth-design.md)
- [JWKS, ротація ключів JWT і міграція RSA → ECDSA P-384](docs/jwks.md)
- [Контракти та правила gRPC](docs/grpc-contracts.md)
- [Видача запрошення й активація](docs/activation.md)
- [Спільне локальне оточення з реальними залежностями](../obs-dev-stack/README.md)

Вибір Spring gRPC 1.0.x для Boot 4.0.x відповідає [офіційній матриці сумісності](https://docs.spring.io/spring-grpc/reference/1.0/getting-started.html). OpenTelemetry налаштовано через [Spring Boot starter](https://docs.spring.io/spring-boot/4.0/reference/actuator/tracing.html).

## Backoffice: блокування клієнтської ідентичності

Окремий `CustomerIdentityAdministrationService` має GetIdentity(userId) та SetIdentityStatus(idempotencyKey, userId, expectedSecurityVersion, status, actorEmployeeId). CustomerIdentity повертає клієнтський userId, status, securityVersion, updatedAt. Ці RPC дозволено лише точним URI SAN із `AUTH_IDENTITY_ADMINISTRATORS`; identity/session/provisioning reader allowlists їх не відкривають. Workload перед викликом авторизує банківського працівника і передає його UUID v4; клієнтський UUID v7 не є actorEmployeeId.

Дозволено тільки ACTIVE ↔ BLOCKED. Цей API не активує PENDING_ACTIVATION і не відкриває CLOSED. Конкурентна зміна securityVersion повертає ABORTED. Перехід атомарно збільшує securityVersion, відкликає всі чинні сесії та refresh tokens, записує human actor + workload + target у власний аудит. Повтор однакової employee-scoped key повертає початкову відповідь; змінений payload із тією самою key відхиляється. Розблокування не відновлює старих сесій і не відновлює MFA attempts, розпочатих до блокування: attempt прив'язано до вихідної securityVersion, перевіреної перед створенням сесії.

Backoffice використовує окремі explicit onboarding кроки provision identity та create profile. Activation secret не проходить через ці Backoffice HTTP endpoints; його видача/доставка залишається окремим довіреним invitation workflow.

## Kafka onboarding

Команди onboarding обробляються через durable inbox та encrypted reply outbox. Конфігурація, topics, workload allowlists і гарантії доставки: [onboarding-kafka.md](docs/onboarding-kafka.md). За замовчуванням participant вимкнено до налаштування Kafka, caller і ключа.


Транзакційний аудит, події, outbox та Kafka relay: [docs/audit.md](docs/audit.md).
