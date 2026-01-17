"""
Yüz tanıma yardımcı fonksiyonları.
"""
import os
import time
import pickle
import threading
from pathlib import Path

import cv2
import face_recognition
import numpy as np

BASE_DIR = Path(__file__).resolve().parent
ENCODINGS_PATH = BASE_DIR / "encodings.pkl"
IMAGES_DIR = BASE_DIR / "yuz_verileri"
IMAGES_DIR.mkdir(parents=True, exist_ok=True)

TOLERANCE = float(os.getenv("FACE_TOLERANCE", "0.5"))
FACE_MODEL = os.getenv("FACE_MODEL", "hog")  # GPU yoksa hog kullan
MIN_FACE_AREA_RATIO = float(os.getenv("FACE_MIN_AREA_RATIO", "0.08"))
MIN_BRIGHTNESS = int(os.getenv("FACE_MIN_BRIGHTNESS", "45"))
ENROLL_SAMPLE_COUNT = int(os.getenv("FACE_ENROLL_SAMPLES", "5"))
MIN_ENROLL_SAMPLES = int(os.getenv("FACE_ENROLL_MIN_SAMPLES", "3"))
VERIFY_SAMPLE_COUNT = int(os.getenv("FACE_VERIFY_SAMPLES", "5"))
VERIFY_CONFIRM_RATIO = float(os.getenv("FACE_VERIFY_CONFIRM_RATIO", "0.6"))
FRAME_DETECTION_INTERVAL = int(os.getenv("FACE_STREAM_INTERVAL", "3"))

camera = None
camera_lock = threading.Lock()
CAMERA_INDEX = int(os.getenv("CAMERA_INDEX", "0"))
CAMERA_BACKENDS = os.getenv("CAMERA_BACKENDS", "DSHOW,MSMF,V4L2,ANY").split(",")
CAMERA_BACKENDS = [b.strip().upper() for b in CAMERA_BACKENDS if b.strip()]
CAMERA_INDEX_FALLBACK = [CAMERA_INDEX] + [
    i for i in range(0, 4) if i != CAMERA_INDEX
]
CAMERA_WIDTH = int(os.getenv("CAMERA_WIDTH", "640"))
CAMERA_HEIGHT = int(os.getenv("CAMERA_HEIGHT", "480"))
CAMERA_FPS = int(os.getenv("CAMERA_FPS", "30"))
CAMERA_FOURCC = os.getenv("CAMERA_FOURCC", "MJPG")
CAMERA_CONVERT_RGB = int(os.getenv("CAMERA_CONVERT_RGB", "1"))


def _apply_camera_settings(cam):
    fourcc = CAMERA_FOURCC.strip().upper()
    if len(fourcc) >= 4:
        cam.set(cv2.CAP_PROP_FOURCC, cv2.VideoWriter_fourcc(*fourcc[:4]))
    cam.set(cv2.CAP_PROP_FPS, CAMERA_FPS)
    cam.set(cv2.CAP_PROP_FRAME_WIDTH, CAMERA_WIDTH)
    cam.set(cv2.CAP_PROP_FRAME_HEIGHT, CAMERA_HEIGHT)
    cam.set(cv2.CAP_PROP_CONVERT_RGB, CAMERA_CONVERT_RGB)
    cam.set(cv2.CAP_PROP_BUFFERSIZE, 1)


def load_encodings():
    """Kayıtlı yüz encoding'lerini yükle."""
    if not ENCODINGS_PATH.exists():
        return {"names": [], "encodings": [], "user_ids": []}
    try:
        with ENCODINGS_PATH.open("rb") as f:
            data = pickle.load(f)
    except Exception:
        return {"names": [], "encodings": [], "user_ids": []}
    if not isinstance(data, dict):
        return {"names": [], "encodings": [], "user_ids": []}
    data.setdefault("names", [])
    data.setdefault("encodings", [])
    if "user_ids" not in data:
        data["user_ids"] = [None] * len(data.get("names", []))
    return data


def save_encodings(data):
    """Encoding'leri güvenli şekilde kaydet."""
    tmp_path = ENCODINGS_PATH.with_suffix(".tmp")
    with tmp_path.open("wb") as f:
        pickle.dump(data, f)
    tmp_path.replace(ENCODINGS_PATH)


def analyze_face(image_bytes):
    """
    Görüntüden yüz encoding'i ve kalite skoru üret.
    Returns: (encoding, kalite, error_message)
    """
    nparr = np.frombuffer(image_bytes, np.uint8)
    img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)

    if img is None:
        return None, 0, "Görüntü okunamadı"

    rgb = cv2.cvtColor(img, cv2.COLOR_BGR2RGB)
    locations = face_recognition.face_locations(rgb, model=FACE_MODEL)

    if len(locations) == 0:
        return None, 0, "Yüz bulunamadı"
    if len(locations) > 1:
        return None, 0, "Birden fazla yüz tespit edildi"

    top, right, bottom, left = locations[0]
    height, width = rgb.shape[:2]
    face_area = max(0, bottom - top) * max(0, right - left)
    frame_area = max(1, height * width)
    area_ratio = face_area / frame_area
    if area_ratio < MIN_FACE_AREA_RATIO:
        return None, area_ratio, "Yüz çok uzak, kameraya biraz yaklaşın"

    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    brightness = float(np.mean(gray))
    if brightness < MIN_BRIGHTNESS:
        return None, area_ratio, "Ortam çok karanlık, daha aydınlık bir yere geçin"

    encodings = face_recognition.face_encodings(rgb, locations)
    if not encodings:
        return None, area_ratio, "Yüz encoding'i alınamadı"

    quality = area_ratio + (brightness / 255.0) * 0.1
    return encodings[0], quality, None


def get_face_encoding_from_image(image_bytes):
    """
    Byte dizisinden yüz encoding'i çıkar.
    Returns: (encoding, error_message)
    """
    encoding, _, error = analyze_face(image_bytes)
    return encoding, error


def register_face(user_id, name, image_bytes):
    """
    Kullanıcı yüzünü kaydet.
    Returns: (success, message)
    """
    samples = image_bytes if isinstance(image_bytes, (list, tuple)) else [image_bytes]
    if not samples:
        return False, "Görüntü alınamadı"

    encodings = []
    best_sample = None
    best_quality = -1
    last_error = None

    for sample in samples:
        encoding, quality, error = analyze_face(sample)
        if error:
            last_error = error
            continue
        encodings.append(encoding)
        if quality > best_quality:
            best_quality = quality
            best_sample = sample

    if len(encodings) < MIN_ENROLL_SAMPLES:
        return False, last_error or "Yeterli sayıda net yüz görüntüsü alınamadı"

    mean_encoding = np.mean(encodings, axis=0)
    norm = np.linalg.norm(mean_encoding)
    if norm > 0:
        mean_encoding = mean_encoding / norm

    data = load_encodings()

    if user_id in data.get("user_ids", []):
        idx = data["user_ids"].index(user_id)
        data["encodings"][idx] = mean_encoding
        data["names"][idx] = name
    else:
        data["names"].append(name)
        data["encodings"].append(mean_encoding)
        data["user_ids"].append(user_id)

    save_encodings(data)

    if best_sample is None:
        best_sample = samples[0]
    safe_name = "".join(c for c in name if c.isalnum() or c in "_ ").strip()
    if not safe_name:
        safe_name = "kullanici"
    person_dir = IMAGES_DIR / f"{safe_name}_{user_id}"
    person_dir.mkdir(parents=True, exist_ok=True)

    nparr = np.frombuffer(best_sample, np.uint8)
    img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    cv2.imwrite(str(person_dir / f"{timestamp}.jpg"), img)

    return True, "Yüz başarıyla kaydedildi"


def verify_face(user_id, image_bytes):
    """
    Kullanıcının yüzünü doğrula.
    Returns: (success, message)
    """
    data = load_encodings()

    if user_id not in data.get("user_ids", []):
        return False, "Kayıtlı yüzünüz bulunamadı"

    idx = data["user_ids"].index(user_id)
    known_encoding = data["encodings"][idx]

    samples = image_bytes if isinstance(image_bytes, (list, tuple)) else [image_bytes]
    if not samples:
        return False, "Görüntü alınamadı"

    encodings = []
    last_error = None

    for sample in samples:
        encoding, _, error = analyze_face(sample)
        if error:
            last_error = error
            continue
        encodings.append(encoding)

    if not encodings:
        return False, last_error or "Yüz bulunamadı"

    distances = [face_recognition.face_distance([known_encoding], encoding)[0] for encoding in encodings]
    matches = [distance <= TOLERANCE for distance in distances]
    match_ratio = sum(matches) / len(matches)
    best_distance = min(distances)

    if match_ratio >= VERIFY_CONFIRM_RATIO:
        return True, f"Yüz doğrulandı (güven: {1 - best_distance:.2f})"
    return False, "Yüz eşleşmedi"


def recognize_face(image_bytes):
    """
    Resimdeki yüzü tanı.
    Returns: (user_id, name, confidence) veya (None, None, 0)
    """
    data = load_encodings()

    if not data.get("encodings"):
        return None, None, 0

    encoding, error = get_face_encoding_from_image(image_bytes)
    if error:
        return None, None, 0

    distances = face_recognition.face_distance(data["encodings"], encoding)
    best_idx = int(np.argmin(distances))
    best_distance = distances[best_idx]

    if best_distance <= TOLERANCE:
        return (
            data["user_ids"][best_idx],
            data["names"][best_idx],
            1 - best_distance,
        )

    return None, None, 0


def get_camera():
    """Kamera nesnesini al (singleton)."""
    global camera
    if camera is None or not camera.isOpened():
        if camera is not None:
            camera.release()
        backends = []
        for backend in CAMERA_BACKENDS:
            if backend == "DSHOW":
                backends.append(cv2.CAP_DSHOW)
            elif backend == "MSMF":
                backends.append(cv2.CAP_MSMF)
            elif backend == "V4L2":
                backends.append(cv2.CAP_V4L2)
            else:
                backends.append(cv2.CAP_ANY)

        camera = None
        for index in CAMERA_INDEX_FALLBACK:
            for backend in backends:
                cam = cv2.VideoCapture(index, backend)
                if cam.isOpened():
                    _apply_camera_settings(cam)
                    camera = cam
                    break
                cam.release()
            if camera is not None:
                break

        if camera is None:
            camera = cv2.VideoCapture(CAMERA_INDEX)
            _apply_camera_settings(camera)
    return camera


def release_camera():
    """Kamerayı serbest bırak."""
    global camera
    if camera is not None:
        camera.release()
        camera = None


def generate_frames():
    """Kamera frame'lerini stream et (generator)."""
    cam = get_camera()
    frame_count = 0
    last_locations = []
    try:
        while True:
            with camera_lock:
                success, frame = cam.read()
            if not success:
                break

            frame_count += 1
            if frame_count % FRAME_DETECTION_INTERVAL == 0:
                rgb = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
                last_locations = face_recognition.face_locations(rgb, model=FACE_MODEL)

            for (top, right, bottom, left) in last_locations:
                cv2.rectangle(frame, (left, top), (right, bottom), (15, 118, 110), 2)

            ret, buffer = cv2.imencode(".jpg", frame)
            if not ret:
                continue
            frame_bytes = buffer.tobytes()

            yield (
                b"--frame\r\n"
                b"Content-Type: image/jpeg\r\n\r\n" + frame_bytes + b"\r\n"
            )
    finally:
        release_camera()


def capture_frames(sample_count=None, warmup=5, delay_ms=80):
    """Birden fazla kare yakala ve bytes listesi döndür."""
    cam = get_camera()
    count = sample_count if sample_count is not None else ENROLL_SAMPLE_COUNT
    frames = []
    try:
        for _ in range(warmup):
            with camera_lock:
                cam.read()

        for _ in range(max(1, count)):
            with camera_lock:
                success, frame = cam.read()
            if not success:
                continue
            ret, buffer = cv2.imencode(".jpg", frame)
            if ret:
                frames.append(buffer.tobytes())
            if delay_ms:
                time.sleep(delay_ms / 1000.0)
    finally:
        release_camera()
    return frames


def capture_frame():
    """Tek kare yakala ve bytes olarak döndür."""
    frames = capture_frames(sample_count=1, warmup=5, delay_ms=0)
    return frames[0] if frames else None
