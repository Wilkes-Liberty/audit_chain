---
section: Changed
---
Drop the unused chart-type argument from the dashboard chart renderer.
Callers only ever passed donut; unknown types already collapsed to donut.
