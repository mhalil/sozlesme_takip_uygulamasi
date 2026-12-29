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


# Sözleşme Takip Uygulaması — Kullanım Kılavuzu (v8.10)

Bu kılavuz, **Sözleşme Takip Uygulaması**'nın temel kullanımını adım adım anlatır.

---

## 1. Uygulama Hakkında

Sözleşme Takip Uygulaması; ihale/sözleşme kayıtlarını, parti bilgilerini, teslim süreçlerini ve işlem adımlarını masaüstü üzerinden takip etmek için geliştirilmiş bir Rust/Slint uygulamasıdır.

---

## 2. Giriş Ekranı

Uygulama açıldığında kullanıcı giriş ekranı gelir.

![Giriş Ekranı](img/01.png)

**Nasıl giriş yapılır?**
1. **Kullanıcı adı** alanına kullanıcı adınızı yazın.
2. **Şifre** alanına şifrenizi yazın.
3. İsterseniz **Beni hatırla** / **Otomatik giriş** seçeneklerini işaretleyin.
4. **Giriş Yap** düğmesine basın.

> Not: Otomatik giriş açılırsa, sonraki açılışlarda kayıtlı kullanıcı bilgisi doğrulanarak uygulama doğrudan ana sayfaya geçebilir.

---

## 3. Ana Ekran ve Sekmeler

Giriş sonrası varsayılan olarak **Güncel Sözleşme ve Parti Bilgileri** sayfası açılır.

![Ana Ekran](img/02.png)

Üst bölümde ana sekmeler bulunur:
- **Güncel Sözleşme ve Parti Bilgileri:** Devam eden/güncel kayıtların kart görünümü.
- **Tüm Sözleşme ve Parti Bilgileri:** Tüm kayıtların tablo görünümü.
- **Takvim Görünümü:** Teslim tarihlerinin aylık takvimde izlenmesi.
- **Sözleşme Bilgileri:** Sözleşme özeti ve seçili sözleşmeye ait parti detayları.
- **Firma Özetleri:** Firma bazlı özet ve ihale geçmişi.
- **İşlem Kayıtları:** Uygulama içi işlem/log kayıtları.

Sağ üstte kullanıcı bilgisi, oturum bilgisi ve yönetim butonları (Ayarlar, Kullanıcı Yönetimi, Hakkında, kısayollar vb.) yer alır.

---

## 4. Güncel Sözleşme ve Parti Bilgileri

Bu sayfa, günlük takip için kullanılan ana ekrandır.

![ekran](img/yy.png)

**Yapabilecekleriniz:**
- Sözleşme/parti kartlarını görüntüleme.
- Firma / İhale filtreleriyle kayıtları daraltma.
- **Adım** (işlem adımları) filtre satırını `▼` butonuyla açıp kapatma.
- Kart üzerindeki **Düzenle** ile kaydı düzenleme.
- Kart üzerindeki **İşlem Adımları** ile işlem adımları penceresini açma.
- Kart bilgilerine çift tıklayarak işlem adımları penceresine hızlı erişme.
- **Excel** ile dışa aktarma.
- **Temizle** ile aktif filtreleri temizleme.

**Kart bilgileri (örnek):**
- IKN / İhale Adı / Firma
- Parti No
- Malzeme miktarı / Parti tutarı
- İşlem adımları durumu
- Parti son teslim tarihi
- Parti bazlı son güncelleme bilgisi
- Gecikme / eksik işlem rozeti

---

## 5. Tüm Sözleşme ve Parti Bilgileri

Bu sekmede tüm kayıtlar tablo halinde listelenir.

![ekran](img/yy.png)


**Yapabilecekleriniz:**
- Sütun başlıklarına tıklayarak sıralama.
- Arama kutusuyla filtreleme.
- Durum filtresi (Tüm İşler / Devam Edenler / Tamamlananlar).
- Satır seçimi ve sağ tıklama menüsü.
- Çoklu seçim (`Ctrl + tıklama`, `Shift + tıklama`, `Ctrl + A`).
- Excel dışa aktarma.

**Arama ipucu:** Arama kutusuna birden fazla terimi `,` `;` veya `|` ile ayırarak yazabilirsiniz (OR arama).
Örnek: `ankara, izmir | beton`

---

## 6. Takvim Görünümü

Takvim görünümü, parti son teslim tarihlerini aylık olarak gösterir.

![Takvim görünümü](img/yy.png)

**Yapabilecekleriniz:**
- Aylar arasında gezinme (`<`, `>`), **Bugün**e dönme.
- Takvim gününe tıklayıp o güne ait kayıtları listeleme.
- Aylık özeti görüntüleme (toplam/ödenen/kalan parti miktarı ve tutar).
- Takvim arama filtresi kullanma.
- Gün/parti kaydında düzenleme ve tarih kaydırma işlemleri.

**Renk anlamları (takvim rozetleri):**
- **Yeşil:** Ödeme belgesi oluşturulmuş kayıt sayısı
- **Kırmızı:** Teslim tarihi geçmiş, ödenmemiş kayıtlar
- **Mavi:** Teslim tarihi henüz gelmemiş, ödenmemiş kayıtlar

---

## 7. Sözleşme Bilgileri

Bu sayfada üst tabloda sözleşme özetleri, alt tabloda seçili sözleşmenin parti detayları gösterilir.

![ekran](img/yy.png)


**Üst tablo (sözleşme özeti):**
- IKN, Firma, İhale Adı
- İhale/Sözleşme/İşe Başlama tarihleri
- Süre (son parti tarihi - işe başlama tarihi)
- Yaklaşık maliyet / sözleşme tutarı
- Toplam / kalan parti

**Alt tablo (parti detayları):**
- Seçili sözleşmeye ait parti satırları

**İşlemler:**
- Sözleşme satırı seçme (tek tık)
- Sağ tıklama bağlam menüsü
- Tarih kaydırma penceresini açma
- Excel dışa aktarma

---

## 8. Firma Özetleri

Firma bazlı toplam ihale sayısı, parti sayısı ve sözleşme ciro bilgileri gösterilir.

![ekran](img/yy.png)

**Yapabilecekleriniz:**
- Firma adına göre arama/filtreleme
- **Detay** butonuyla firmanın ihale geçmişi penceresini açma
- Excel dışa aktarma
- Görünür kayıtların toplamını alt satırda görme

**İhale Geçmişi (Detay) penceresi:**
- Firmaya ait ihalelerin listesi
- Satıra tıklayınca sadece satır seçilir (başka işlem tetiklenmez)
- Excel dışa aktarma

---

## 9. İşlem Kayıtları

Uygulamada yapılan önemli işlemler (ekleme, güncelleme, silme, tema değişimi vb.) log olarak listelenir.

![ekran](img/yy.png)

**Özellikler:**
- Zaman, kullanıcı, işlem ve detay sütunları
- Arama/filtreleme
- Yenileme
- Detay sütunu geniş alanda gösterilir ve uzun metinler alt satıra kayar

---

## 10. Kayıt Düzenleme ve İşlem Adımları

### 10.1 Kayıt Düzenle
Kayıt düzenleme penceresinde sözleşme/parti bilgileri sekmeler halinde düzenlenir.

![ekran](img/yy.png)

Tipik alanlar:
- Temel bilgiler (firma, IKN, ihale adı, tarihler vb.)
- İşlem adımları (ambar teslimi, testler, kabul, fatura, ödeme belgesi)
- Parti/teslim bilgileri
- Açıklama ve diğer detaylar

### 10.2 İşlem Adımları Penceresi
Karttan veya menüden açılan işlem adımları penceresinde adımlar hızlıca işaretlenebilir.

![ekran](img/yy.png)

**Kısayollar:**
- `Ctrl + A`: Tüm adımları seç
- `Ctrl + Shift + A`: Seçimleri temizle

### 10.3 Hızlı Durum Güncelleme (Güncel kartlar)
Güncel sayfadaki hızlı durum güncelleme alanında teslim/kabul/ödeme adımları pratik şekilde güncellenebilir.

---

## 11. Yeni Kayıt ve Yeni Parti Ekleme

### 11.1 Yeni İhale Kaydı
“Yeni İhale Ekle” ile yeni sözleşme/kayıt oluşturma penceresi açılır.

![ekran](img/yy.png)

### 11.2 Yeni Parti Ekleme
Seçili sözleşme için yeni parti(ler) eklenebilir.
- Parti no başlangıcı ve adet bilgisi girilir.
- İlk yeni parti teslim tarihi hesaplama mantığına göre gösterilir.
- Tarihler otomatik hesaplanır ve kayıt sırasında kullanılır.

![ekran](img/yy.png)

---

## 12. Tarih Kaydırma (Öteleme)

Seçili sözleşme için tarihleri toplu olarak ileri/geri alabilirsiniz.

![ekran](img/yy.png)

**Kullanım:**
1. Sözleşme satırına sağ tıklayın.
2. **Tarih Kaydır** seçeneğini açın.
3. Gün farkını girin ( `+` / `-` butonları kullanılabilir).
4. Kaydırılacak tarih alanlarını işaretleyin.
5. **Kaydırmayı (Ötelemeyi) Uygula** butonuna basın.

Uygulama, ilgili tarihleri ve teslim süresi hesaplarını günceller.

---

## 13. Ayarlar

Ayarlar penceresi sekmeli yapıdadır.

![ekran](img/yy.png)


### 13.1 Sütun Ayarları
Tablolarda hangi sütunların görüneceğini yönetebilirsiniz.

![ekran](img/yy.png)

### 13.2 Bilgi Kartları-ana-ekran
Kartlardaki görünüm/alan tercihleri yönetilir.

![ekran](img/yy.png)

### 13.3 Laboratuvarlar / İhale Türü / İhale Usulü / Ambarlar
Listeleri ekleme, düzenleme, silme işlemleri yapılır.

![ekran](img/yy.png)

### 13.4 Yedek Yönetimi

![ekran](img/yy.png)

- Yedek al
- Yedekleri listele
- Seçili yedeği geri yükle
- Seçili yedeği sil

### 13.5 Görünüm (Temalar ve Yazı Ayarları)

![ekran](img/yy.png)

- Hazır tema seçimi
- Özel tema kaydetme
- Tema renk bileşenlerini özelleştirme
- Yazı boyutu / renk / buton görünümü gibi ayarlar
- Ayarlar kullanıcı bazlı kaydedilir

**Hazır temalar:**
- Açık Klasik (Varsayılan)
- Okyanus Mavisi
- Gül Kurusu
- Koyu Gece
- Orman Yeşili

---

## 14. Kullanışlı Kısayollar

![ekran](img/yy.png)

- `Ctrl + F`: Aktif sayfadaki arama kutusuna odaklan
- `Alt + X`: Aktif filtreyi temizle
- `F5`: Aktif sekmeyi yenile
- `Ctrl + F5`: (ilgili ekranda) teslim sürelerini yeniden hesaplama
- `Ctrl + Tab` / `Ctrl + Shift + Tab`: Ana sekmeler arasında geçiş (Ayarlar açıksa Ayarlar sekmeleri)
- `Ctrl + A`: Tabloda/işlem adımlarında çoklu seçim (bağlama göre)
- `Ctrl + Shift + A`: İşlem adımı seçimlerini temizle
- `Esc`: Açık pencere/menüyü kapat

---

## 15. İpuçları

![ekran](img/yy.png)


- Filtrelerde birden fazla kelime ararken `, ; |` kullanabilirsiniz.
- Koyu tema kullanıyorsanız, görünüm ayarlarından tema ve yazı ayarlarını kullanıcı hesabınıza göre özelleştirebilirsiniz.
- Önemli işlemlerden önce **Yedek Yönetimi** üzerinden yedek almanız önerilir.

---

## 16. Sorun Giderme (Kısa)

- **Uygulama açılıyor ama veriler görünmüyor:** Doğru çalışma dizininde/ doğru veritabanı ile açıldığından emin olun.
- **Tema düzgün görünmüyor:** Ayarlar > Görünüm’den tema yeniden seçin ve kaydedin.
- **Eski görünüm açılıyor:** Eski binary/AppImage yerine yeni derlenen dosyayı çalıştırdığınızdan emin olun.

---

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
