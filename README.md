# Sözleşme Takip Uygulaması

Sözleşme Takip Uygulaması; ihale/sözleşme kayıtlarını, parti bilgilerini, teslim süreçlerini ve işlem adımlarını masaüstü üzerinden takip etmek için geliştirilmiş bir uygulamadır.

## Uygulama Ne İşe Yarar?

Uygulama; sözleşme ve parti bazlı verileri tek ekranda toplamak, geciken/eksik işlemleri görünür kılmak, arama-filtreleme yapmak ve raporlamak amacıyla kullanılır.

Özellikle şu ihtiyaçlara yöneliktir:
- İhale/sözleşme bilgilerinin kayıt altına alınması
- Parti teslim tarihlerinin ve süreç durumlarının takibi
- Ödeme/kabul/teslim gibi işlem adımlarının izlenmesi
- Firma bazlı özetlerin görüntülenmesi
- Excel dışa aktarım ve yedekleme işlemlerinin yapılması

## Temel Özellikler

- **Giriş ve kullanıcı yönetimi:** Kullanıcı girişi, kullanıcı rolleri, aktif kullanıcı görüntüleme.
- **Güncel sözleşme/parti görünümü:** Güncel kayıtların kart/listeler halinde takibi.
- **Tüm sözleşme ve parti bilgileri:** Tüm kayıtların tablo görünümünde listelenmesi, sıralama ve filtreleme.
- **Sözleşme bilgileri sayfası:** Üst tabloda sözleşme özeti, alt tabloda seçili sözleşmeye ait parti detayları.
- **Parti ve işlem adımları takibi:** Ambar teslimi, heyet haberi, test başlangıç/sonuç, kabul, fatura, ödeme belgesi gibi adımların işaretlenmesi.
- **Takvim görünümü:** Teslim tarihlerinin aylık takvimde gösterimi, gün bazlı kayıt listesi, aylık özet.
- **Filtreleme ve arama:** Metin arama, firma/ihale filtreleri, işlem adımı filtresi; aramada `, ; |` ile çoklu (OR) arama desteği.
- **Tarih kaydırma (öteleme):** Seçili sözleşmeye ait tarih alanlarını gün bazında ileri/geri öteleme.
- **Firma özetleri:** Firma bazlı ihale/parti/tutar özetleri ve firma ihale geçmişi detayı.
- **Excel dışa aktarma:** Liste/özet verilerinin Excel dosyasına aktarılması.
- **Yedek yönetimi:** Veritabanı yedeği alma, yedekleri listeleme, geri yükleme ve silme.
- **Ayarlar:**
  - Sütun görünürlüğü/ayarları
  - Laboratuvar, ihale türü, ihale usulü ve ambar listeleri yönetimi
  - Kullanıcıya özel görünüm ayarları
- **Tema desteği:**
  - Hazır temalar: Açık Klasik (Varsayılan), Okyanus Mavisi, Gül Kurusu, Koyu Gece, Orman Yeşili
  - Kullanıcı bazlı tema kaydı
  - Özel tema kaydetme/silme (yetki kurallarıyla)
- **Kısayollar:** Sekme geçişi, arama odaklama, filtre temizleme, yenileme, seçim ve pencere kısayolları.

## Kullanılan Teknolojiler

- **Programlama Dili:** Rust
- **Arayüz (GUI) Framework:** Slint
- **Veritabanı:** SQLite (`rusqlite`)
- **Platform:** OpenCode üzerinde geliştirildi
- **Yöntem:** Vibe Coding

## Geliştirici

- **Vibe Coder:** Mustafa Halil GÖRENTAŞ
- **Kaynak Kod:** https://github.com/mhalil/sozlesme_takip_uygulamasi

## Sürüm

- Mevcut uygulama etiketi: **v8.10**

## Lisans

GPL Lisansı altında dağıtılmaktadır.  
2026
