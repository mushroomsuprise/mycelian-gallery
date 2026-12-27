# Mycelian template gallery

Template packs made by people who stream with [Mycelian](https://github.com/mushroomsuprise/mycelian). Browse and install them in the app:
**Template packs → Gallery**.

## Share a pack

1. In Mycelian, open **Template packs → Share**, choose what goes in, and add a name, a description and a picture.
2. Click **Send to the gallery**. Mycelian saves a `.zip` file and opens the submission form here. You need a free GitHub account.
3. Drag the file into the form and submit it. A check answers within a minute or two. If something is wrong, edit your submission and attach a new file.
4. A maintainer installs the pack, looks at it, and lists it.

Packs can be up to 10 MB. Only share pictures, sounds and fonts you are allowed to share.
To change or remove your pack, open an issue from the same account.

## For maintainers

**Set up once**

1. Create a public repository named `mycelian-gallery` under the account in Mycelian's `modules/pack_gallery.py` (`OWNER`), and push this folder to its `main` branch. Use git for that: an upload in the browser leaves out the hidden `.github` folder, and submissions don't work without it.

The workflows ask for the permissions they need themselves. Nothing else has to be set up.

**Review a submission**

1. Read the report under it. It lists the pack's own JavaScript, HTML and the websites it loads from. If you don't understand what a script does, don't publish it.
2. Download the attached file, open it with **Template packs → Open a file**, and look at the overlays.
3. Comment the `/publish …` line from the report. The long code is the file's fingerprint: if the creator swaps the file after your review, it isn't published.
   When a pack with the same name is listed, the report has a second line that puts the new one in its place. Check that it comes from the same creator.
   Publish one pack at a time, and wait for the answer: GitHub drops a request when two others are waiting.

**Remove a pack:** delete its file in `packs/`. The list updates by itself.

**Look at a pack on your computer:** `python tools/gallery.py check FILE`
