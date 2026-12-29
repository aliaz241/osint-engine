---
name: image-vision
description: Vision clue extraction from public-place photos: OCR signs, script/language, scene statistics, EXIF. Trigger: image intent.
---
# Image vision skill
- RapidOCR sign text + script detection; sky/vegetation/shadow scene stats; EXIF/GPS.
- Sign words spawn place intents. Scene/climate readings are inference with low confidence.
- GeoCLIP-class heavy models unavailable on this server; light alternative must be labeled as guess-with-reasons.
