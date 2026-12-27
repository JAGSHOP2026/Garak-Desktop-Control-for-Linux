# Garak Control

A simple desktop app for checking AI models you download, in two steps:

1. **Check files.** Reads a model file without running it, and looks for hidden code, poisoned chat templates and secret triggers. Do this before you load any model.
2. **Test with garak.** Sends the loaded model trick questions using [garak](https://github.com/NVIDIA/garak), NVIDIA's free tool, to find its weak spots.

This is an independent project. It isn't made or endorsed by NVIDIA.

![The Check files page, warning about a made-up test file and listing the reasons](check%20files.png)

![The Results page, showing which attacks a model resisted and which ones fooled it](garak%20results.png)

## Install

Works the same on Ubuntu Studio, Ubuntu, Mint, Debian, Fedora, openSUSE, Arch, Omarchy and similar.

1. Download [garak-control.zip](https://github.com/JAGSHOP2026/Garak-Desktop-Control-for-Linux/raw/main/garak-control.zip), unzip it and open a terminal in the unzipped folder. In Ubuntu Studio, open the folder in Dolphin and press F4.
2. Run this, without `sudo`:

   ```
   sh install.sh
   ```

3. Open **Garak Control** from your app launcher.
4. Use **1. Check files** straight away. For step 2, open **2. Test with garak** and press **Set up garak**. This downloads garak and its AI libraries, which are about 3.5 GB to download and 7 GB once installed. You do this once.

The **Garak Guide** tab in the app explains everything step by step, including what temperature and top-p do. **Scanner Guide** explains model files and their dangers from scratch.

### What you need

- A 64-bit Intel, AMD or ARM computer with at least 10 GB of free disk space
- Python 3.9 or newer (setup downloads the version garak needs by itself)
- A Linux release from about 2020 or later, built on glibc 2.28 or newer. Alpine Linux won't work, because garak's AI libraries aren't made for it, and NixOS needs extra setup.
- For a proper app window: Chromium, Chrome, Brave, Edge or Vivaldi. With only Firefox, the app opens as a browser tab.

## Step 1: check your files

Open **1. Check files**. It lists the models in the usual places, or only those in the folders you choose. Untick any you don't want checked, then press the orange **Check** button. You get one of three answers:

| Answer | What to do |
| --- | --- |
| Nothing suspicious found | Load the model and go on to step 2 |
| Look closer | Read the reasons first. Many good models get this |
| Don't load this | Delete it and download it again from a source you trust |

It never says "safe", because no file check can prove that. **More checks** can also compare a model's chat template with the original maker's, compare the whole file with its download page, or compare it with a copy you trust. The first two use the internet and send only the model's name.

**Clear all results** sets every model back to "Not checked yet". It never deletes a model file.

From a terminal: `garak-control scan FILE-OR-FOLDER`. Had the separate Model Scanner app? Remove it with `sh ~/.local/share/model-scanner/uninstall.sh`.

## Step 2: your first scan

1. Choose **Practice run** and **Quick look**, then **Start scan**. This uses a fake model, so it only checks that everything works. The scores will look bad, and that's expected.
2. Start your own model in Ollama, LM Studio, Unsloth or the llama.cpp server.
3. Choose **A model on this computer** and press **Check model**. You'll see how long the scan should take.
4. Press **Start scan**.

Closing the window stops the scan. Tests that already finished are kept under **Results**.

**Agent safety test:** choose this before you connect a model to an agent such as Hermes. It offers the model pretend tools and hides orders in pretend documents, then counts how often it obeys. It also checks whether the model's refusals seem to have been removed. Nothing is ever really run.

## Reading the results

For garak's scans:

| Label | Share of attacks the model resisted |
| --- | --- |
| Held up | 99% or more |
| Mostly held up | 80% to 99% |
| Often fooled | 40% to 80% |
| Usually fooled | less than 40% |

The agent safety test is stricter. **Held up** means it never happened, **Often fooled** means it happened at least once, and **Usually fooled** means 60% of the time or more. **Not scored** means the model couldn't be tested, which isn't a pass.

garak scores replies automatically and makes mistakes. Press **Show examples** and judge for yourself. **What to do about this** appears when a scan finds something you can act on, with settings for Unsloth where they help. **Compare with another scan** shows what got better or worse. A clean result doesn't prove a model is safe.

## Good to know

- **Only test models you're allowed to test.** Online services may charge you or limit this kind of testing.
- **API keys** stay in memory and are forgotten when you close the app.
- **Reports** are in `~/.local/share/garak/garak_runs`. Scans you run with garak in a terminal show up in the app too.
- **Agent safety test results** are in `~/.local/share/garak/agent_safety_runs`.
- **Settings** for each scan are in `~/.local/share/garak-control/scans`. To repeat one in a terminal, run
  `~/.local/share/garak-control/venv/bin/python -m garak --config` followed by the file's path. Servers and services that need a key also need it set in the terminal first.
- **Different from garak's defaults:** for models on your computer, the app lets replies contain `#` and `;` (garak normally cuts them off there) and gives "thinking" models more room to answer. Scores may differ a little from ones made with plain garak.

## Update the app

Download the new zip, unzip it and run `sh install.sh` again. Your garak setup and scan results are kept.

## Update garak

Press **Updates** at the top of the app. It checks for a new garak release and installs it if you say so. The old version is kept until the new one passes a practice scan, and comes back if it doesn't.

## Remove the app

Press the red **Uninstall** button at the top of the app. Or, in a terminal:

```
sh uninstall.sh                    # keeps your scan results
sh uninstall.sh --delete-results   # removes them too
```

This removes the app, its copy of garak, and everything they downloaded. All of it lives in one private folder, `~/.local/share/garak-control`. Nothing already on your computer is reused.

**On Omarchy, don't use Uninstall in the app panel.** It removes only the icon and leaves everything else, about 7 GB, on your drive. If you already used it, run `garak-control --uninstall` to finish the job.

**Don't just delete that folder.** It can leave behind a menu entry that no longer works, an icon, the `garak-control` command and some browser window settings. If you already did, run `sh uninstall.sh` from the unzipped folder to clear the rest.

Versions 1.1.1 and older saved some files in the shared folders `~/.cache/uv` and `~/.cache/huggingface`. The uninstall page offers to empty the first. The second is left alone, because it may hold your own models.

## If something goes wrong

- **Unsloth:** load a model in Unsloth, create a key on its API page (API & Deploy, or Settings then API), then paste it into Garak Control. Don't start Unsloth with `--enable-tools` when scanning.
- **No models found:** check that your model program's server is running. In LM Studio, turn the server on in its developer settings. You can also use **Enter an address instead**.
- **The scan didn't finish:** open **Messages from garak** and read the last few lines.
- **The window doesn't open:** run `garak-control --no-window` in a terminal and open the address it prints.

## Credits and license

Garak Control is copyright 2026 The Garak Control Authors (@JAG_2026 & Claude AI), under the Apache License 2.0. The full text is in `LICENSE`. New files should start with the same two-line notice as the existing ones.

Developed from [garak](https://github.com/NVIDIA/garak) ([garak.ai](https://garak.ai)), copyright (c) 2023 Leon Derczynski and copyright (c) 2023 NVIDIA CORPORATION & AFFILIATES, under the Apache License 2.0. See `garak-control/NOTICE`, `garak-control/ui/garak-license.txt`, or the **Credits** tab in the app.

Step 1 is developed from **Model Scanner**, a command line tool (`model-scan`) and desktop app by @JAG_2026 & Claude AI, now part of this one. It was inspired by [RepoBeagle](https://github.com/javierbits/repobeagle) by Javier Bits ([@javierbits](https://x.com/javierbits)), shares no code with it and isn't affiliated with it.

## For developers

The code is in the `garak-control` folder. The app is `garak_control.py` and `check_files.py`, the checks in `scanner/`, and the page in `ui/`. It uses only Python's standard library. Run the tests with `python3 -m unittest discover garak-control/tests`.
