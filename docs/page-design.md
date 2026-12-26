# Pwn handbook

[Broker](https://real-fruit-snacks.github.io/pwn-broker/), [Term](https://real-fruit-snacks.github.io/pwn-term/), [Shop](https://real-fruit-snacks.github.io/pwn-shop/), [Playbooks](https://real-fruit-snacks.github.io/pwn-playbooks/) and [Report](https://real-fruit-snacks.github.io/pwn-report/) share a navigation bar. Keep that order on every page and in each README. The current project has an orange underline and `aria-current="page"`.

## Navigation

- Put the product icon, project name, section links and theme control above the scroll area. The project name returns to the five guides.
- Keep the five guide links visible on phones. Collapse the local section links into the page menu. Escape closes it and returns focus to the menu button.
- Link to [Term downloads](https://real-fruit-snacks.github.io/pwn-term/#downloads) for the Windows and Linux desktop app. Term maintains its own release links.
- Without JavaScript, keep the guide links and local navigation visible.

## Color and motion

Use the [RFS brand manual](https://real-fruit-snacks.github.io/rfs-brand/) and the local copies of `rfs.css` and `rfs-components.css`. Start in dark mode. The theme control remembers a choice across the five guides on the same origin. Respect reduced motion and keep navigation usable when storage is unavailable.

Use Steel for the guide icons and Beacon Orange for the current project. Keep the underline visible in both themes so the active link does not depend on color alone.

`rfs.css` and `rfs-components.css` are byte for byte the ones in rfs-brand v3.3.2, `brand/tokens/`. Change the kit in rfs-brand and copy it here, never the other way round. The page loads each stylesheet and script with the first 12 digits of its SHA-256 as `?v=`, so a browser never mixes an old file with a new page: change that value with the file.

## Artwork and maintenance

Use the project’s own icon and cover illustration. Keep the title and actions in HTML. Serve Big Shoulders Stencil, Albert Sans and Azeret Mono locally with their licenses.

The CSS and JavaScript sections headed `Pwn handbook` are shared by all five guides. Broker, Shop, Playbooks and Report also share the foundations before the `this page` marker. Check the five links in dark and light mode, at 320 px and at desktop width, whenever navigation changes.
