---
title: PDQL_сборник_запросов
tags: [vm, pdql, maxpatrol, vulnerabilities, sre]
aliases:
  - PDQL сборник запросов
  - сборник PDQL запросы
type: справочник
source: сборник PDQL запросы.docx
verified: 2026-11-18
created: 2026-11-18
course: Управление уязвимостями
связанные: "[[PDQL_анатомия_запроса]]"
---

# PDQL_сборник_запросов

> [!abstract] Кратко
> Рабочая коллекция типовых PDQL-запросов для MaxPatrol VM: справочник статусов и ключевых полей уязвимостей, два десятка готовых запросов, условия динамических групп, политики и единый каркас «типовых наборов» на 6 состояний × 4 типа объектов. Часть запросов исправлена относительно исходника (журнал проверки в конце) — используй исправленные версии.

## Справочник

### Статусы уязвимости `Host.@Vulners.Status`

| Статус (RU) | Значение |
|---|---|
| Новая | `new` |
| В работе | `inProgress` |
| Исправляется | `awaitingFix` |
| Требуется проверка | `stale` |
| Просрочена | `overdue` |
| Устранена | `fixed` |
| Исключена | `excluded` |

### Ключевые поля

| Поле | Смысл |
|---|---|
| `@Vulners.KB` | ID паспорта уязвимости (для join с `@VulnerPassport`) |
| `Metrics.Exploitable` | Есть ли эксплуатация |
| `Metrics.HasFix` | Есть ли патч/фикс |
| `Metrics.HasNetworkAttackVector` | Сетевой вектор атаки |
| `FixType` | `undefined` / `auto` / `manual` — покрыта ли политика |
| `IsDanger`, `IsTrend` | Опасная / трендовая |
| `Host.@Importance` | Значимость актива (`H` и др.) |
| `@CumulativeVulnerability` | Интегральная уязвимость актива |

## Запросы и фильтры

### Уязвимости операционной системы

~~~sql
select(@Host as "IP адрес", Host.OsName as "Название ОС", host.@nodevulners as "Название уязвимости",
host.@nodevulners.SeverityRating as "Уровень опасности", host.@nodevulners.Score as "Оценка уязвимости",
host.@nodevulners.description as "Описание уязвимости", host.@nodevulners.HowToFix as "Описание устранения уязвимости",
host.@nodevulners.CVEs as "CVE-идентификатор", host.@nodevulners.status as "Статус", host.@nodevulners.Tags as Примечание)
| sort("IP адрес" ASC)
| filter("Название уязвимости" != null and "Уровень опасности" in ['High','Critical'] and not("Статус" = "fixed"))
| group("IP адрес")
~~~

### Уязвимости в программном обеспечении

~~~sql
select(@Host as "IP адрес", Host.OsName as "Название ОС", host.softs.@vulners as "Название уязвимости",
host.softs.@vulners.SeverityRating as "Уровень опасности", host.softs.@vulners.Score as "Оценка уязвимости",
host.softs.@vulners.description as "Описание уязвимости", host.softs.@vulners.HowToFix as "Описание устранения уязвимости",
host.softs as "Название ПО", host.softs.@vulners.CVEs as "CVE-идентификатор",
host.softs.@vulners.status as "Статус", host.softs.@vulners.Tags as Примечание)
| sort("IP адрес" ASC)
| filter("Название уязвимости" != null and "Уровень опасности" in ['High','Critical'] and not("Статус" = "fixed"))
| group("IP адрес")
~~~

### Уязвимости сетевых служб

~~~sql
select(@Host as "IP адрес", Host.OsName as "Название ОС", host.Endpoints<TransportEndpoint>.@vulners as "Название уязвимости",
host.Endpoints<TransportEndpoint>.@vulners.SeverityRating as "Уровень опасности",
host.Endpoints<TransportEndpoint>.@vulners.Score as "Оценка уязвимости",
host.Endpoints<TransportEndpoint>.@vulners.description as "Описание уязвимости",
host.Endpoints<TransportEndpoint>.@vulners.HowToFix as "Описание устранения уязвимости",
host.Endpoints<TransportEndpoint>.Port as Порт, host.Endpoints<TransportEndpoint>.Protocol as Протокол,
host.Endpoints<TransportEndpoint>.@vulners.CVEs as "CVE-идентификатор",
host.Endpoints<TransportEndpoint>.@vulners.status as "Статус", host.Endpoints<TransportEndpoint>.@vulners.Tags as Примечание)
| sort("IP адрес")
| filter("Название уязвимости" != null and "Уровень опасности" in ['High','Critical'] and not("Статус" = "fixed"))
| group("IP адрес")
~~~

### Активы с высокой значимостью: эксплуатируемая уязвимость с удалённым исполнением ⚠️исправлено

> В исходнике фильтр `fix = true/false` — синтаксически невалидно (логический литерал не может быть двойственным). По условию задачи («с фиксом или без фикса») правильное решение — вывести `HasFix` колонкой и не фильтровать по нему.

~~~sql
select(@Host, Host.OsName, host.@vulners, host.@vulners.metrics,
host.@vulners.metrics.Exploitable as exploit, host.@vulners.metrics.HasFix as fix,
host.@vulners.metrics.HasNetworkAttackVector as remote, Host.@vulners.Status as status, Host.@Importance as importance)
| filter((exploit = true and remote = true and importance = 'H') and not(status = 'fixed'))
| sort(@Host ASC) | group(@Host)
~~~

Если нужны только «без фикса» — добавить `and fix = false`; только «с фиксом» — `and fix = true`.

### Количество уязвимого ПО на активах

~~~sql
select(@Host, host.softs.@vulners, host.softs.@vulners.KB, host.softs.@vulners.Status,
host.softs.@vulners.StatusReason, host.softs.@vulners.FixType, host.softs.@vulners.DueTime,
host.softs.@vulners.Metrics, host.softs.@vulners.IssueTime, host.softs.@vulners.HowToFix, Host.Softs.Name)
| filter(host.softs.@vulners.Status in ['new','overdue'])
| select(@Host, Host.Softs.Name, host.softs.@vulners.HowToFix) | unique()
| group(Host.Softs.Name, COUNT(*)) | sort("COUNT(*)" DESC)
~~~

### Эксплуатируемая уязвимость, есть фикс, но не установлен (группировка по хосту)

~~~sql
select(@Host, Host.OsName, host.@vulners, host.@vulners.metrics,
host.@vulners.metrics.Exploitable, host.@vulners.metrics.HasFix, Host.@vulners.Status)
| filter((host.@vulners.metrics.HasFix = true and host.@vulners.metrics.Exploitable = true) and not(Host.@vulners.Status = 'fixed'))
| sort(@Host ASC) | group(@Host)
~~~

### Поиск важных уязвимостей

~~~sql
select(@Host, Host.OsName, Host.@CreationTime, Host.@UpdateTime,
Host.@vulners.IsDanger, Host.@vulners.IsTrend, Host.@vulners.Metrics,
Host.@vulners.CVEs.Item, Host.@vulners.status)
| filter(Host.@vulners.IsDanger = true)
~~~

### Порты и уязвимости на них

~~~sql
select(@Host, host.Endpoints<TransportEndpoint>.Port, host.Endpoints<TransportEndpoint>.Protocol,
host.Endpoints<TransportEndpoint>.@vulners)
| filter(host.Endpoints<TransportEndpoint>.@vulners != null)
~~~

### Уязвимое ПО: новые и просроченные сетевые уязвимости (join с паспортом)

~~~sql
filter(Host)
| select(@Host, host.softs.@vulners.KB, host.softs.@vulners.Status, host.softs.@vulners.StatusReason,
host.softs.@vulners.FixType, host.softs.@vulners.DueTime, host.softs.@vulners.Metrics,
host.softs.@vulners.IssueTime, host.softs.@vulners.HowToFix, Host.Softs.Name)
| filter((host.softs.@vulners.Metrics.HasNetworkAttackVector = true) AND (host.softs.@vulners.Status in ['new','overdue']))
| unique()
| join(select(@VulnerPassport) as vp, host.softs.@vulners.KB = vp.@VulnerPassport.ID)
| select(@Host, Host.Softs.Name, vp.@VulnerPassport, host.softs.@vulners.Status, host.softs.@vulners.StatusReason,
host.softs.@vulners.FixType, host.softs.@vulners.DueTime, host.softs.@vulners.Metrics,
host.softs.@vulners.IssueTime, host.softs.@vulners.HowToFix)
| group(@Host, Host.Softs.Name, COUNT(*))
~~~

> Синтаксис ссылки на поля вложенного запроса через `псевдоним.Сущность.Поле` (`vp.@VulnerPassport.ID`) соответствует официальному паттерну PT (`U.UnixHost.User.ID`). Первое включение стоит проверить в своей среде.

### Установленное ПО не из White-листа (группировка по ПО)

~~~sql
filter(Host.Softs.Name)
| select(@Host, Host.HostType, Host.OsName, Host.Softs.Name)
| filter(Host.Softs.Name not in ['7-Zip','Acrobat Reader DC','TortoiseSVN','VBScript','vsFTPd','WinRar'])
| unique() | group(@Host, Host.Softs.Name) | group(Host.Softs.Name, COUNT(*))
~~~

### Уязвимости с указанием конкретных пакетов Unix

~~~sql
select(@UnixHost as "Хост", UnixHost.Packages.@vulners as "Уязвимость", UnixHost.Packages.Name as "Название пакета",
UnixHost.Packages.version as "Версия пакета", UnixHost.Packages.@vulners.CVEs as "Идентификатор уязвимости")
| filter("Идентификатор уязвимости" != null)
~~~

### Версия ПО и путь установки

~~~sql
select(@Host, host.softs.@vulners, host.softs.@vulners.KB, host.softs.@vulners.Status,
host.softs.@vulners.StatusReason, host.softs.@vulners.FixType, host.softs.@vulners.DueTime,
host.softs.@vulners.Metrics, host.softs.@vulners.IssueTime, host.softs.@vulners.HowToFix,
Host.Softs.Name, host.softs.Version, host.softs.InstallPath, host.softs.Vendor)
| filter(host.softs.@vulners.Status in ['new','overdue'])
| select(@Host, Host.Softs.Name, host.softs.Vendor, host.softs.@vulners.HowToFix,
host.softs.Version, host.softs.InstallPath) | unique()
| group(Host.Softs.Name, COUNT(*)) | sort("COUNT(*)" DESC)
~~~

### Поиск конкретной уязвимости (PrintNightmare, Zerologon)

> В исходнике Zerologon ошибочно указан тем же CVE, что и PrintNightmare. **PrintNightmare — `CVE-2021-34527`, Zerologon — `CVE-2020-1472`** (официальные идентификаторы, не из документа).

~~~sql
Host.@vulners.CVEs contains "CVE-2021-34527"
Host.@vulners.CVEs intersect ["CVE-2021-34527", "CVE-2020-1472"]
Host.@vulners.CVEs.Item in ["CVE-2021-34527", "CVE-2020-1472"]
Host.@vulners.CVEs.Item = "CVE-2021-34527"
Host.@vulners.CVEs.Item like "%2021-34527"
~~~

### ТОП-20 уязвимых активов

~~~sql
select(@Host, Host.@vulners)
| filter(Host.@vulners != null)
| group(@Host, COUNT(Host.@vulners)) | sort("COUNT(Host.@vulners)" DESC) | limit(20)
~~~

### Список установленных КВ

~~~sql
select(@WindowsHost, WindowsHost.Updates.UpdateId)
| filter(WindowsHost.Updates.UpdateId) | group(@WindowsHost)
~~~

### Самые «гуляющие» USB-носители

~~~sql
select(WindowsHost.UsbDevices.Caption, WindowsHost.UsbDevices.Description,
WindowsHost.UsbDevices.DeviceID, WindowsHost.UsbDevices.@Type, WindowsHost.Hostname)
| filter(WindowsHost.UsbDevices.Description like "%Storage%" or WindowsHost.UsbDevices.Description like "%FC%")
| select(WindowsHost.Hostname, WindowsHost.UsbDevices.Description, WindowsHost.UsbDevices.DeviceID)
| group(WindowsHost.UsbDevices.DeviceID, COUNT(*)) | sort("COUNT(*)" DESC)
~~~

### Уязвимости конкретного хоста с учётом статуса

> `xxxxx` — подставить IP/FQDN актива.

~~~sql
qsearch("xxxxx")
| select(@Host, Host.OsName, Host.@CreationTime, Host.@vulners, Host.@vulners.Status)
| sort(@Host ASC) | group(Host.@vulners.Status, COUNT(*))
~~~

### Открытые порты не из списка

~~~sql
select(@Host, Host.OsName, Host.Endpoints<TransportEndpoint>.Port, Host.Endpoints<TransportEndpoint>.Status)
| filter(Host.Endpoints<TransportEndpoint>.Status = 'Open' and Host.Endpoints<TransportEndpoint>.Port not in [135, 139, 443, 445])
| sort(@Host ASC)
~~~

### Уникальные уязвимости с группировкой по ОС (join с паспортом)

~~~sql
select(@Host, host.@vulners.KB, host.@nodevulners, host.@vulners.Status, Host.OsName)
| filter(host.@vulners.Status in ['overdue']) | unique()
| join(select(@VulnerPassport) as vp, host.@vulners.KB = vp.@VulnerPassport.ID)
| select(@Host, Host.OsName, vp.@VulnerPassport.id, vp.@VulnerPassport.Name) | unique()
| group(Host.OsName, COUNT(*)) | sort("COUNT(*)" DESC)
~~~

### Все экземпляры уязвимостей на всех хостах с группировкой по ОС

~~~sql
select(@Host, host.@vulners.KB, host.@nodevulners, host.@vulners.Status, Host.OsName)
| filter(host.@vulners.Status in ['overdue']) | unique()
| join(select(@VulnerPassport) as vp, host.@vulners.KB = vp.@VulnerPassport.ID)
| select(@Host, Host.OsName, vp.@VulnerPassport.id, vp.@VulnerPassport.Name) | unique()
| group(Host.OsName, COUNT(*)) | sort("COUNT(*)" DESC)
~~~

> Оба запроса в исходнике идентичны — вероятно, в «все экземпляры» задумывался фильтр по всем статусам, а не только `overdue`.

### УЗ, обнаруженные brute force

~~~sql
select(@Host as Host, Host.Endpoints<TransportEndpoint>.Service as Service,
Host.Endpoints<TransportEndpoint>.Port as Port,
Host.Endpoints<TransportEndpoint>.Service.Checks<RemoteAccessAccountBruteforce>.Login as Login,
Host.Endpoints<TransportEndpoint>.Service.Checks<RemoteAccessAccountBruteforce>.Password as Password)
| filter(Login and Password) | sort(Host DESC)
~~~

> В исходнике `<TransportEndpoint> as Port` — псевдоним на всю сущность; исправлено на `.Port as Port`.

### Два и более сетевых интерфейсов ⚠️исправлен заголовок

> Условие `>= 2` — это «два и более», а не «более 2-х», как в исходнике. Для строго «более двух» — `> 2`.

~~~sql
filter(not NetworkDeviceHost)
| select(@Host, Host.Interfaces.Name as name, Host.Interfaces.IsEnabled as enabled)
| filter(enabled = true and name and name != "lo" and name != "Npcap Loopback Adapter")
| group(@Host, COUNT(*) as "Кол-во") | filter("Кол-во" >= 2)
~~~

### Пользователи AD (дин. группа с фильтром Activedirectory)

~~~sql
select(@ActiveDirectory, ActiveDirectory.Domains.Users.UserPrincipalName,
ActiveDirectory.Domains.Users.WhenCreated,
ActiveDirectory.Domains.Users.UserAccountControl.PasswordExpired,
ActiveDirectory.Domains.Users.AccountExpires, ActiveDirectory.Domains.Users.PwdLastSet,
ActiveDirectory.Domains.Users.UserAccountControl.AccountDisable)
| sort(ActiveDirectory.Domains.Users.PwdLastSet ASC)
~~~

### Динамика интегральной уязвимости на активах ✅проверено по официальному примеру PT

~~~sql
timepoint(now()-1w) | select(@Host, host.@CumulativeVulnerability as "1w_ago")
| join(timepoint(now()-3d) | select(@Host, host.@CumulativeVulnerability as "3d_ago") as Q, @Host = Q.@Host)
| join(select(@Host, host.@CumulativeVulnerability as "now") as Qq, @host = qq.@host)
| select(@Host, "1w_ago", Q."3d_ago", Qq."now") | unique()
~~~

> **Дыра источника:** запрос «Просрочены (ОС)» из журнала правок в экспорте отдельным блоком не напечатан — по журналу из него удалён хвостовой фильтр `Windows Vista / 6.0.6002`. Вероятно, он свёрнут в шаблон «Типовых наборов» (состояние «Просрочены» × объект «ОС»). Не достраиваю.

## Динамические группы

| Группа | Условие |
|---|---|
| Хосты с конкретными уязвимостями | `Host.@vulners.CVEs.Item in ['CVE-2017-0148','CVE-2017-0144','CVE-2017-0146','CVE-2017-0143','CVE-2017-0145']` |
| Уязвимость определённого ПО | `host.softs[name = 'Google Chrome' and @vulners]` |
| Adobe Reader 11.0.7 | `Host[Softs[Vendor = 'Adobe Systems' and Name = 'Reader' and Version = '11.0.7']]` |
| ActiveDirectory | `ActiveDirectory` |
| Роль AD ⚠️исправлено | `Host.HostRoles.Role = 'Directory Service' or Host.HostRoles.Role = 'Domain Controller'` |
| Почтовые серверы | `Host.HostRoles.Role = 'Mail Server'` |
| Check Point | `NetworkDeviceHost.Vendor = 'Check Point'` |
| Cisco | `NetworkDeviceHost.Vendor = 'Cisco'` |
| Linux/Unix | `LinuxHost or UnixHost` |
| Рабочие станции Windows | `Host[HostType = 'Desktop' and OsName like 'Windows%']` |
| Серверы Windows | `Host[HostType = 'Server' and OsName like 'Windows%']` |
| TeamViewer | `Host.Softs.Name = 'TeamViewer'` |

> **Роль AD:** в исходнике `AND` — поле не может одновременно равняться двум разным значениям, результат всегда пуст. Правильно через `or` либо `in [...]`.
> **Списки CIDR:** оператор `in` принимает список значений — по официальным примерам PT подмаска указывается в квадратных скобках (`ip in [127.0.0.1/8]`).

## Политики

| Тип политики | Фильтр |
|---|---|
| Трендовые уязвимости | `Host.@vulners.IsTrend = true` |
| [Вручную] Ещё нет патча/фикса ⚠️ | `Host.@vulners.Metrics.HasFix = false` |
| [Плановое] Эксплуатируемая, есть фикс, не установлен ✅ | `host.@vulners.metrics.HasFix = true and host.@vulners.metrics.Exploitable = true` |
| [Плановое] Патчинг Windows-серверов | Группа «Серверы» + `Host.@nodevulners.Metrics.HasFix = true` |

> **⚠️ В [Вручную]:** добавка `or Host.@vulners.IssueTime = null` из исходника сомнительна — отсутствие времени выявления не означает отсутствие патча; она искусственно расширит выборку в ручную политику. Рекомендую оставить только `HasFix = false`.

## Типовые наборы (6 состояний × 4 типа объектов)

Единый каркас — меняется только путь к сущности и предикат статуса/покрытия:

~~~sql
select(@Тип, <Путь>.Name, <Путь>.Version, <Путь>.@NodeVulners, <Путь>.@NodeVulners.DiscoveryTime,
<Путь>.@NodeVulners.Status, <Путь>.@NodeVulners.FixType, <Путь>.@NodeVulners.IsDanger, <Путь>.@NodeVulners.Tags)
| filter(<Путь>.@NodeVulners <ДОПОЛНИТЕЛЬНЫЙ_ПРЕДИКАТ>)
| limit(0) | group(<Путь>.Name, <Путь>.Version, COUNT(*)) | sort("COUNT(*)" DESC)
~~~

Пути к сущности по типам объектов:

| Тип объекта | @Тип | Путь `<Путь>` |
|---|---|---|
| ОС | `@Host` | `Host.@NodeVulners` (группировка: `Host.OsName, Host.OsVersion`) |
| Сетевые службы | `@Host` | `Host.Endpoints<TransportEndpoint>.@vulners` (группировка: `Port, .@vulners.name`) |
| ПО | `@Host` | `Host.Softs.@NodeVulners` (группировка: `Host.Softs.Name, Host.Softs.Version`) |
| Linux-пакеты | `@UnixHost` | `UnixHost.Packages.@NodeVulners` (группировка: `UnixHost.Packages.Name, .Version`) |

Подстановки предиката `<ДОПОЛНИТЕЛЬНЫЙ_ПРЕДИКАТ>`:

| Состояние | Предикат |
|---|---|
| Все | — (без доп. условий) |
| Не покрыты политиками | `and <Путь>.FixType = "undefined" and <Путь>.Status = "new"` |
| Покрыты политиками | `and <Путь>.FixType = "auto" and <Путь>.Status != "fixed"` |
| Просрочены | `and <Путь>.Status = 'overdue'` |
| Устранены | `and <Путь>.Status = 'fixed'` |
| Исключены | `and <Путь>.Status = 'excluded'` |

> Для сетевых служб группировка по `Port, .@vulners.name`; для ОС — по `Host.OsName, Host.OsVersion`.

## Маппинг на матрицу приоритизации

Параметры из [[Приоритизация_Уязвимостей_PT]] и их PDQL-поля:

| Параметр матрицы | PDQL-поле |
|---|---|
| CVSS 3.1 | `Host.@vulners.Score`, `Host.@vulners.SeverityRating` |
| Внешний периметр | `Metrics.HasNetworkAttackVector`, сеть группы (`Host.IpAddress in [х.х.х.х/24]`) |
| Наличие exploit | `Metrics.Exploitable` |
| Регулятор | ручная метка / `VulnerPassport` (проверка по спискам) |
| Трендовость | `Host.@vulners.IsTrend = true` |
| BLOCKED (СЗИ) | отсутствие сетевого вектора + ручная пометка |
| Значимость актива | `Host.@Importance = 'H'` |

## Журнал проверки (2026-11-18)

Проверено и подтверждено по открытым примерам Positive Technologies:

- Паттерн `timepoint(...) | select(...) | join(... as Q, @Host = Q.@Host) | select(..., Q."alias", Qq."alias")` — идентичен официальному примеру «Интегральная уязвимость активов за три периода».
- Дин. группа «Отсутствует KB982018» — дословно совпадает с примером PT.
- Общая грамматика `select | filter | sort | group | join | unique | limit` и ссылка на поля вложенного запроса через `псевдоним.Сущность.Поле` — соответствуют справочному порталу PT.
- Фильтрация по псевдонимам колонок (`t = 'Software'`, `"Кол-во" >= 2`) — легальна.

Исправлено относительно исходника:

1. `fix = true/false` → условие убрано из фильтра, `HasFix` выведено колонкой.
2. В «Просрочены (ОС)» удалён хвостовой фильтр `Windows Vista / 6.0.6002` — он обнулял выборку.
3. Дин. группа «AD role»: `AND` → `or`.
4. `Host.IpAddress in 192.168.x.0/24` → `in [192.168.x.0/24]`.
5. Brute force: `.Port as Port` вместо псевдонима на всю сущность.
6. Zerologon: в исходнике повторён CVE PrintNightmare; указан верный `CVE-2020-1472`.
7. Пробелы внутри идентификаторов (`host . softs .@ vulners`, `UsbDevices.@ Type`) нормализованы — это артефакты конвертации docx.
8. Заголовок «Более 2-х интерфейсов» уточнён до «два и более» (условие `>= 2`).
9. Из политики [Вручную] исключено сомнительное `or IssueTime = null` (оставлено с пометкой).

## Связи

- [[PDQL_анатомия_запроса]] — разбор механики конвейера на типовом запросе
- [[Приоритизация_Уязвимостей_PT]] — что делать с найденным (матрица приоритетов)
- [[MaxPatrol_10_Полный_Цикл_УУ]] — как сборник встраивается в полный цикл
