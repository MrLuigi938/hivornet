# Eigene Memes für den VNC-Desktop

Bilder in diesem Ordner erscheinen im Bildbetrachter des falschen Desktops (Dock → Bildbetrachter, Ordner „Memes“ auf dem Desktop oder im Dateimanager), in der Reihenfolge der Dateinamen. Zahlen werden als Zahlen sortiert: 1, 2, 3 … 10, 11.

- Formate: PNG, JPEG oder GIF (bei GIF nur das erste Bild)
- Höchstens 5 MB je Datei und 2048 × 2048 Pixel. Größere Bilder werden übersprungen.
- Angezeigt wird höchstens 420 × 300 Pixel, größere Bilder verkleinert der Honeypot beim Start. Am besten passt ein Seitenverhältnis von etwa 7 : 5.
- Höchstens 40 Memes.
- Im Honeypot liegen Memes und Hintergründe mit 256 Farben (leicht gerastert), das spart drei Viertel des Speichers.
- Zum Verkleinern der Dateien selbst: `cd tools/vncassets && go run . -shrink ../../honeypot/vncdesk` (Anzeigegröße, JPEG-Qualität 70; ersetzt nur, was dadurch kleiner wird).
- Die Bilder werden beim Bauen fest in den Honeypot eingebettet. Neue Bilder wirken erst nach dem nächsten Bauen (`go build` im Ordner `honeypot`).

Bitte nur Bilder, die du weitergeben darfst: Sie liegen im öffentlichen Repository und jeder, der sich per VNC verbindet, sieht sie.
