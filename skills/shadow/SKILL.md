---
name: shadow
description: Shadow/sun chronolocation with NOAA solar formulas. Trigger: shadow intent or EXIF place+date.
---
# Shadow skill
- Shadow azimuth = sun azimuth + 180; shadow ratio = 1/tan(elevation).
- Scan the day, return compatible times. Two-band date ambiguity must be stated.
- Result anchors to the public place asset and spawns map verification.
