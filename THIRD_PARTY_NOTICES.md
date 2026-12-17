# Сторонние компоненты Signflow

Это уведомление относится к Windows-сборке Signflow. Оно не меняет лицензию самого Signflow. Используйте исходники приложения и файл сборки из того же коммита, что и распространяемый EXE: [репозиторий Signflow](https://github.com/sadevillaine999/Signflow), [рецепт сборки](build.ps1).

## Qt и Qt for Python

Интерфейс использует PySide6 Essentials **6.12.1** и Shiboken6 **6.12.1**. Версия используемого Qt: **6.12.1**. Код интерфейса обращается к QtCore, QtGui, QtWidgets и QtSvg. В Windows-пакете также есть транзитивная зависимость QtNetwork из Qt Base и плагины платформы, изображений и TLS. Для Qt-компонентов действуют их собственные условия; к варианту распространения по LGPLv3 прилагаются [текст LGPLv3](licenses/Qt-LGPL-3.0.txt) и [текст GPLv3](licenses/Qt-GPL-3.0.txt).

Исходники соответствующих версий от разработчиков Qt:

- [Qt Base 6.12.1](https://download.qt.io/official_releases/qt/6.12/6.12.1/submodules/qtbase-everywhere-src-6.12.1.zip), в том числе QtCore, QtGui, QtWidgets и QtNetwork. [Опубликованная контрольная сумма](https://download.qt.io/official_releases/qt/6.12/6.12.1/submodules/qtbase-everywhere-src-6.12.1.zip.mirrorlist).
- [Qt SVG 6.12.1](https://download.qt.io/official_releases/qt/6.12/6.12.1/submodules/qtsvg-everywhere-src-6.12.1.zip). [Опубликованная контрольная сумма](https://download.qt.io/official_releases/qt/6.12/6.12.1/submodules/qtsvg-everywhere-src-6.12.1.zip.mirrorlist).
- [Qt Image Formats 6.12.1](https://download.qt.io/official_releases/qt/6.12/6.12.1/submodules/qtimageformats-everywhere-src-6.12.1.zip), откуда поставляются плагины ICNS, TGA, TIFF, WBMP и WebP. [Опубликованная контрольная сумма](https://download.qt.io/official_releases/qt/6.12/6.12.1/submodules/qtimageformats-everywhere-src-6.12.1.zip.mirrorlist).
- [Qt for Python 6.12.1, включая PySide6 и Shiboken6](https://download.qt.io/official_releases/QtForPython/pyside6/PySide6-6.12.1-src/pyside-setup-everywhere-src-6.12.1.zip). [Опубликованная контрольная сумма](https://download.qt.io/official_releases/QtForPython/pyside6/PySide6-6.12.1-src/pyside-setup-everywhere-src-6.12.1.zip.mirrorlist).

Двоичные зависимости Qt берутся из пакетов [PySide6 Essentials](https://pypi.org/project/PySide6-Essentials/6.12.1/) и [Shiboken6](https://pypi.org/project/shiboken6/6.12.1/). Условия использования и уведомления о сторонних компонентах Qt также входят в исходники соответствующих модулей.

### Как запустить Signflow со своей сборкой Qt

1. Возьмите исходники Signflow того же коммита. Подготовьте 64-разрядные Python и MSVC для одной архитектуры. Соберите нужные модули Qt 6.12.1 по [официальной инструкции для Windows](https://doc.qt.io/qt-6/windows-building.html).
2. Если в вашей сборке меняются привязки Python или их бинарный интерфейс, соберите локальные пакеты PySide6 и Shiboken6 по [инструкции Qt for Python](https://doc.qt.io/qtforpython-6/building_from_source/windows.html), передав путь к `qtpaths.exe` из своей сборки Qt. Установите эти совместимые пакеты в выделенную `.venv` вместо исходных колес. Используйте ту же архитектуру Python и тот же вариант сборки MSVC для Qt и привязок.
3. Из корня проекта запустите `.\build.ps1 -OneDir`. Это [режим PyInstaller `--onedir`](https://pyinstaller.org/en/stable/operating-mode.html#bundling-to-one-folder). Результат: `dist\Signflow\Signflow.exe` и отдельные файлы зависимостей.
4. В сборке из отдельного каталога вы также можете заменить установленные Qt DLL и связанные плагины на свои совместимые варианты без изменения кода Signflow. Сначала найдите фактическое размещение библиотек: `Get-ChildItem -LiteralPath .\dist\Signflow -Recurse -Filter Qt6Core.dll`. Сохраняйте структуру каталога и не смешивайте плагины и библиотеки с несовместимым бинарным интерфейсом. Запустите `dist\Signflow\Signflow.exe` после замены.

Никаких дополнительных ограничений на разрешённую лицензией Qt замену библиотеки, повторную компоновку и отладку её изменений это уведомление не вводит.

## Вспомогательные программы

- **zsign 1.1.3** (`zsign.exe`): локальная подпись с собственным сертификатом и профилем. [Исходники версии](https://github.com/zhlynn/zsign/tree/v1.1.3), [MIT License](https://github.com/zhlynn/zsign/blob/v1.1.3/LICENSE).
- **go-ios 1.3.2** (`ios.exe`): команды работы с устройством по USB. [Исходники версии](https://github.com/danielpaulus/go-ios/tree/v1.3.2), [MIT License](https://github.com/danielpaulus/go-ios/blob/v1.3.2/LICENSE).
- **isideload 0.6.4**: включён в Rust-компонент входа и автоматической подписи. Использован [исходный код из этого репозитория](apple/vendor/isideload) с [приложенной лицензией MIT](apple/vendor/isideload/LICENSE).

## zsign 1.1.3: MIT License

```text
MIT License

Copyright (c) 2026 zhlynn

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## go-ios 1.3.2: MIT License

```text
MIT License

Copyright (c) 2019 danielpaulus

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## isideload 0.6.4: MIT License

```text
MIT License

Copyright (c) 2025 nab138

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
