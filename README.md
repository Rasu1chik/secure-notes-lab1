# Secure Notes API

Учебный REST API для личных записей. Flask обслуживает HTTP-запросы, SQLite хранит учётные записи и заметки, PyJWT выдаёт и проверяет токены.

## Запуск

Используйте Python 3.14. Команда `create-user` запросит пароль дважды без отображения ввода. Длина пароля составляет от 12 до 256 печатных символов.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
export LAB1_JWT_SECRET="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python -m flask --app app create-user demo
python -m flask --app app run --host 127.0.0.1 --port 5000
```

Приложение создаёт базу `instance/notes.sqlite3`. Переменная `LAB1_DATABASE` задаёт другой путь. Значение `LAB1_JWT_SECRET` должно содержать не менее 32 случайных ASCII-символов. При смене ключа ранее выданные токены перестают действовать.

## API

- `POST /auth/login` принимает JSON с полями `username` и `password`. Возвращает `200`, `access_token`, `token_type` и `expires_in`. При неверных учётных данных возвращает `401`.
- `GET /api/data` возвращает `200` и массив `items` с записями текущего пользователя.
- `POST /api/data` принимает JSON с полем `text` и возвращает `201` с `id` и экранированным `text`. Длина текста после удаления пробелов по краям составляет от 1 до 500 печатных символов.

Оба метода `/api/data` принимают заголовок `Authorization: Bearer <JWT>`. Отсутствующий, неверный или просроченный токен даёт `401`. Некорректное тело запроса даёт `400`, а тело свыше 16 КиБ даёт `413`.

В другом терминале выполните запрос без токена и проверьте ответ `401`. Затем войдите под учётной записью `demo`, добавьте запись и прочитайте список.

```bash
API_URL=http://127.0.0.1:5000
curl -sS -i "$API_URL/api/data"

TOKEN=$(
  python3 -c 'import getpass, json; print(json.dumps({"username": "demo", "password": getpass.getpass()}))' |
  curl -fsS -H 'Content-Type: application/json' --data-binary @- "$API_URL/auth/login" |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["access_token"])'
)

curl -fsS -i -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data '{"text":"Цена < 100 & доставка"}' "$API_URL/api/data"
curl -fsS -i -H "Authorization: Bearer $TOKEN" "$API_URL/api/data"
```

## Меры защиты

- **SQL-инъекции.** В запросах SQLite значение логина, идентификатор владельца и текст заметки передаются как параметры `?` через `sqlite3.execute`. Приложение формирует запросы из заранее заданных SQL-строк.
- **XSS.** Приложение сохраняет исходный текст в SQLite и применяет `html.escape` при чтении и создании записи. Ответ содержит `Content-Type: application/json` и `X-Content-Type-Options: nosniff`. HTML-клиент должен вставлять полученный текст в безопасный для контекста элемент.
- **Аутентификация.** Werkzeug хранит хеш пароля с солью и параметрами `scrypt:32768:8:1`. Код выдаёт JWT на 15 минут. Обработчик `before_request` проверяет подпись HS256, издателя, аудиторию и срок действия токена на обоих маршрутах `/api`. Для неизвестного логина выполняется проверка фиктивного хеша, а ответ совпадает с ответом на неверный пароль.
- **Разграничение доступа.** Сервер берёт идентификатор владельца из `sub` проверенного токена. По нему он фильтрует выборку и привязывает новые записи к владельцу.

## Тесты и CI

Запустите локальные тесты командой `python -m unittest discover -s tests -v`. Они проверяют вход, хранение хеша, отсутствие и срок действия JWT, подпись, создание и чтение записей, экранирование и изоляцию пользователей.

GitHub Actions запускает проверки при `push` и `pull_request`. В задании `API tests and Bandit` выполняются тесты и статический анализ `app.py`. Задание `OWASP Dependency-Check and pip-audit` анализирует зафиксированные зависимости. Dependency-Check завершает проверку ошибкой при CVSS от 7, а pip-audit проверяет Python-пакеты по реестру PyPI. Отчёты сохраняются в артефактах `bandit-report` и `dependency-reports` соответствующего запуска.

В GitHub Actions Bandit проанализировал 167 строк без срабатываний. OWASP Dependency-Check и pip-audit проверили 8 Python-пакетов без активных находок. [Отчёты GitHub Actions](https://github.com/Rasu1chik/secure-notes-lab1/actions/workflows/ci.yml).

![Метрики отчёта Bandit](docs/evidence/bandit.png)

![Сводка отчёта OWASP Dependency-Check](docs/evidence/dependency-check.png)

Правило `ci/dependency-check-suppressions.xml` исключает `CVE-2025-45770` только для `pkg:pypi/pyjwt@2.15.1`. В записи CVE указан сторонний PHP-пакет `lcobucci/jwt` версии 5.4.3. [Запись CVE](https://www.cve.org/CVERecord?id=CVE-2025-45770), [репозиторий lcobucci/jwt](https://github.com/lcobucci/jwt), [PyJWT в PyPI](https://pypi.org/project/PyJWT/2.15.1/).
