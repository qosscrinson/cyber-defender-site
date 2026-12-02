---
title: MaxPatrol_VM_PDQL_MOC
aliases:
  - MOC — MaxPatrol VM и PDQL
tags: [moc, maxpatrol, pdql, управление_уязвимостями]
type: moc
source: вебинар «Работа с активами и уязвимостями в MaxPatrol VM» (Positive Technologies)
created: 2026-11-18
course: Киберзащитник
---

# MaxPatrol VM и PDQL: карта кластера

> [!abstract] Кратко
> Карта кластера знаний по вебинару MaxPatrol VM. Шесть тематических веток: основы, язык PDQL, уязвимости, процессы, архитектура, перспектива. Каждая заметка связана со смежными — Obsidian собирает обратные ссылки и граф автоматически.

## 1. Зачем нужно
Вебинар разбит на 26 заметок, и без карты он превращается в свалку. MOC решает три задачи: новичку даёт маршрут чтения, практику — справочник по синтаксису и кейсам, руководителю процесса — контур внедрения (активы → политики → дашборды).

## 2. Простыми словами
Это карта города: улиц нет, пока не нарисуешь схему. Отсюда расходятся все ветки кластера, и любая заметка не дальше двух переходов от любой другой. Читать сверху вниз либо открыть Graph View (`Ctrl+G`) и посмотреть структуру целиком.

## 3. Технические детали

```mermaid
flowchart TD
    MOC[00 MOC] --> BASICS[Основы]
    MOC --> LANG[Язык PDQL]
    MOC --> VULN[Уязвимости]
    MOC --> PROC[Процессы]
    BASICS --> N01[01 Введение]
    BASICS --> N02[02 Активы]
    N02 --> N03[03 Актуальность]
    N02 --> N04[04 Сбор данных]
    N04 --> N05[05 Вычисление уязвимостей]
    LANG --> N06[06 PDQL]
    LANG --> N07[07 Модель]
    LANG --> N08[08 Классы]
    LANG --> N09[09 Табличные операции]
    LANG --> N10[10 Фильтры до/после select]
    LANG --> N11[11 qsearch]
    N10 --> N13[13 Кейс: KB-патч]
    VULN --> N16[16 Паспорта]
    N16 --> N17[17 Метрики]
    N17 --> N18[18 Экземпляры]
    N18 --> N19[19 Статусы]
    PROC --> N20[20 Политики]
    PROC --> N21[21 Дашборды]
    PROC --> N22[22 Роли]
    N21 --> N23[23 SIEM+MPM]
    MOC --> ROAD[Архитектура и перспектива]
    ROAD --> N24[24 Roadmap]
    ROAD --> N25[25 Q&A]
```

- Язык запросов в этой связке — **PDQL (Positive Data Query Language)**; расшифровка и примеры — в [[06_pdql_language]].
- Практика по запросам вынесена в отдельный слой: [[91_moc_practice]].

## 4. Пример / команда
Три маршрута чтения под разные роли:

1. Новичок: [[MaxPatrol_VM_Введение]] → [[MaxPatrol_VM_Активы_Основы]] → ветка PDQL по порядку номеров.
2. Практик, изучающий язык: [[06_pdql_language]] → [[10_filter_select_order]] → [[13_case_missing_kb_patch]].
3. Руководитель процесса: [[MaxPatrol_VM_Активы_Основы]] → [[19_vuln_statuses_lifecycle]] → [[20_remediation_exclusion_policies]] → [[21_dashboards_widgets]].

## 5. Для ИБ
- Синтаксис в примерах кластера сверялся с открытыми источниками, но перед применением на живой системе проверяйте по официальной документации вендора — интерфейс продукта меняется между версиями.
- Для SOC-аналитика кластер закрывает левую часть работы (уязвимости на активе) и помогает говорить с уязвимостным блоком на одном языке.

## 6. Вопросы для самопроверки
1. Каковы шесть веток кластера и чем отличаются маршруты новичка, практика и руководителя?
2. Где в структуре живёт практика по запросам и почему она вынесена отдельно?

## Связи
- [[MaxPatrol_VM_Введение]]
- [[MaxPatrol_VM_Активы_Основы]]
- [[MaxPatrol_VM_Политики_Актуальности]]
- [[MaxPatrol_VM_Сбор_Данных_Режимы_Сканирования]]
- [[05_data_processing_vuln_computation]]
- [[06_pdql_language]]
- [[07_object_model]]
- [[07b_host_contexts_hierarchy]]
- [[08_base_classes_query]]
- [[09_aliases_table_ops]]
- [[10_filter_select_order]]
- [[11_qsearch]]
- [[12_pdql_practice_cases]]
- [[13_case_missing_kb_patch]]
- [[14_grouping_os_software]]
- [[15_bruteforce_dictionaries]]
- [[16_vulnerability_passports]]
- [[17_vulnerability_metrics]]
- [[18_vulnerability_instances]]
- [[19_vuln_statuses_lifecycle]]
- [[20_remediation_exclusion_policies]]
- [[21_dashboards_widgets]]
- [[22_role_based_access]]
- [[23_siem_mpm_shared_assets]]
- [[24_limits_roadmap]]
- [[25_qna]]
- [[91_moc_practice]]
