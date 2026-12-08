// Package pqtest содержит локальный loopback-тест строгого профиля
// VLESS + REALITY (X25519MLKEM768 + TLS_AES_256_GCM_SHA384).
//
// Пакет не является production-кодом. Тест запускает собранный бинарник
// bin/xray-pq-strict, локальный TLS-target и HTTP-origin; все сокеты
// слушают/подключаются только к 127.0.0.1.
package pqtest
