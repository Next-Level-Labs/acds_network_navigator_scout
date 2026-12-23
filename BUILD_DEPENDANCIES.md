Dec 23 2026


Bassically. You'll need quite a few dependancies VIA apt mostly

the typical list is libwebkit 4.0  stick to webkit4.0 4.1 will work should work but this is dialed for 4.0
GTK3.0 not 4 ther huge structural changes in 4+ and I don't really like them

and running make should give you indicators what you need to compile in the errors and a quick google OOPS duckgo 
 search will dial them in for you to APT get them

THESE BELOW they also will compain give you an error that google willl let you know what to install
THIS lamma build is pretty generic so the default build build should work fine (make sure you get them propplery installed into /usr or /usr/local/
The lamma.ccp is compiled from sources git 3.0 STABLE
The Whisper.ccp is also the pulbiic GIT for the actual wisper.ccp ...

you compile these and make sure they get install into /usr or /usr/local
use --prefix flag or the equivilent CMAKE_INSTALL flag I'll update this section very soon for ALL

the MAKE file will automatically check for llama libraries and whisper libararuies they ARE different and have no dependdacies on each other.

The whisper converts the voice is for voice
lamma.ccp will run the models

Together they are blended together into threads and streaming in this code

Once its built it should run fine in any LINUX GUI GNOME whataver. the GTK is linked into the navigator so ... there no conflicts
I run these navigators right from X so I just boot xfwm and xterm with STARTX X

OHHHHHHHH NVIDIA drivers !!!!!
that can be a nightmare or NOT...
THIS CODE REQUIRES TENSOR CORES  and 8GB GPU memory should be fine to run a QWEN 3.5 4B somtehing like that
System memory... 8 GB should be fine at a minumum... you may want to disable some running services and stuff , harden you linux a bit... there piles of stuff can be turned off to gain mroe memory.
This code is streaming IO so it doesn;t really keep much ram going. I find each navigator footprint is pertty tinay i think around 200MB until the model loads.
Whisper usually runs in the CPU so give 1/4 2/6 you can balance this out in the AI control panel to get a feel for youre hardware.

ALL hardware and configuration are all differnet in little to larger ways in a varaiety of things.
This code once compiled properly is stable and works well.
its got mroe work to do but it's alot of fun I'll show you how it all works and its eactuall easy to do C once you C see.
if you can connect things together like lego
You'll love C

Merry Christmas !!
I hope everyone on the planet takes advatage of this AI and the assitance it can help us in so many ways
if we do it right !!! 
This code is actually deisgned first as assitive learning and accessibility device and software
and for disable people can now... interact ... there soo much more for us to explore






