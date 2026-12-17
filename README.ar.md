# سيفن6 لأدوات المطورين

[English](README.md)

فحص تمهيدي محلي للمطورين المستقلين والاستوديوهات الصغيرة. يعمل على Python 3.10 أو أحدث، بلا اعتماديات وقت التشغيل أو حساب أو خادم أو تتبع.

- `inspect`: هيكل المشروع والملفات الأساسية والإعدادات والتكرار والحجم والاعتماديات.
- `android`: بيان Android والقيم الصريحة في Gradle والأذونات والإعلانات التجريبية والأيقونات؛ لا ضمان لقبول المتجر.
- `privacy`: مؤشرات الأسرار والبيانات الشخصية محليًا؛ لا يعرض القيم أو أسماء الملفات الحساسة.
- `release`: تقرير الإصدار من ملف JSON صريح؛ يدعم Markdown وJSON وHTML.
- `game`: مؤشرات Godot وUnity وUnreal وHTML5 وThree.js دون تشغيل المحركات أو قياس الأداء.

سبقْ الأمر بخيار لغة التقارير `--lang ar` بعد اسم الأداة ومسارها، مثل:
`sevn6-devkit android examples/android --lang ar --format json`.

التثبيت دون إنترنت: `python -m pip install --no-index --no-deps path/to/wheel.whl` بعد الحصول على حزمة wheel. من المصدر استخدم `PYTHONPATH=src` مع `python -m sevn6_devkit` (في PowerShell: `$env:PYTHONPATH = "src"`). الفحص للقراءة فقط ويكتب إلى الطرفية. راجع [الحدود](docs/limits.md) قبل مشاركة التقارير. ترخيص MIT لا ينقل حقوق العلامة.
